# Windows DLL Loading Internals & DLL Side-Loading Detection Research

**Research period:** November 23–29, 2026  
**Author:** Busra Ugur  
**Focus:** Windows Internals · PE structures · Runtime debugging · Endpoint telemetry · Detection Engineering  
**Status:** Laboratory research completed; detection-engine validation pending

## 1. Research objective

This research connects the Windows DLL loading lifecycle with observable endpoint telemetry. The goal is to understand how a library is located, mapped into a process, initialized and unloaded, then use that understanding to investigate DLL side-loading in an isolated laboratory and develop experimental Sigma detections.

## 2. Laboratory environment

| Component | Tool / configuration |
|---|---|
| Endpoint | Windows 10 x64, VirtualBox |
| Development | Visual Studio 2022, C++ |
| Debugging | WinDbg |
| Runtime observation | Process Monitor (Procmon) |
| Endpoint telemetry | Sysmon 15.21 |
| Emulation | Atomic Red Team, T1574.001 Test #4 |
| Detection format | Sigma |
| Data analysis | PowerShell, EVTX and JSON |

All emulation was performed in a dedicated virtual machine with a pre-test snapshot.

## 3. DLL loading fundamentals

A custom C++ loader and a demonstration DLL were used to observe the library lifecycle. The DLL emitted debug messages on `DLL_PROCESS_ATTACH` and `DLL_PROCESS_DETACH`.

The loader called `LoadLibraryW`, checked the returned handle, waited for user input, and called `FreeLibrary`.

### Search behavior

- Loading by full path identifies the requested library directly; dependencies can still require separate resolution.
- Loading by filename requires Windows to resolve the library according to the applicable search rules.
- Moving the DLL away from the executable directory caused the filename-only load to fail in the observed configuration (`GetLastError() = 126`). This error can also indicate a missing dependency.
- Adding the DLL directory to the current command prompt's `PATH` restored loading from that shell. This environment change applies to that shell and its subsequently created child processes, not automatically to Visual Studio.
- Search behavior depends on application type, loader flags, Known DLLs, already-loaded modules, system configuration and other factors; it is not a single universal directory sequence.

### Runtime lifecycle

1. The loader resolves the module and maps the PE image into the process virtual address space.
2. It performs required initialization, including relocations and dependency/import resolution where applicable.
3. For the demonstration DLL, the entry point invokes initialization code and the `DLL_PROCESS_ATTACH` notification reaches `DllMain`.
4. `LoadLibraryW` returns an `HMODULE` representing the loaded module (its base address in this experiment).
5. `FreeLibrary` decrements the module reference count. When the count reaches zero, normal explicit unloading invokes detach processing before unmapping the image.

The DLL is mapped into virtual memory, not copied onto the stack. A local variable on the stack may contain its module handle. Unloading does not automatically clear that variable or delete the DLL file from disk.

## 4. WinDbg investigation

| Command | Purpose |
|---|---|
| `bu loader!main` | Set a deferred breakpoint at the loader's main function. |
| `bu KERNELBASE!LoadLibraryW` | Observe entry into the library-loading API. |
| `g` | Resume execution until a breakpoint or another debugger event. |
| `r rcx` / `du @rcx` | Inspect the first x64 argument and display the UTF-16 path it points to. |
| `gu` | Execute until the current function returns. |
| `r rax` / `lm m DemoDLL` | Compare the returned module handle with the mapped module base. |
| `dq @rbp+8 L1` | Read the 8-byte value stored at the calculated stack address. |
| `t` | Execute one instruction to observe a state change. |
| `!dh DemoDLL` | Inspect the loaded PE headers. |
| `bu KERNELBASE!FreeLibrary` | Observe the unloading API. |

<img width="1920" height="870" alt="image" src="https://github.com/user-attachments/assets/af22be24-ff95-49b3-b94d-d6c96aed385d" />


### Register and stack observation

The first argument to `LoadLibraryW` was observed in RCX. After returning, RAX contained the module base `0x00007ffadb420000`.

```asm
mov qword ptr [rbp+8], rax
cmp qword ptr [rbp+8], 0
```

The `mov` stores the returned handle at the memory address calculated from RBP + 8. RBP itself is not changed. Before executing the instruction, the memory slot held an older value; afterward, it contained the module base. The subsequent `cmp` checks whether the handle is zero.

### PE headers and sections

The mapped image began with the DOS `MZ` signature. The DOS header field `e_lfanew` locates the PE header; PE section headers describe each section's relative address, size and characteristics.

| Section | RVA | Section characteristics | Purpose |
|---|---:|---|---|
| `.textbss` | `0x1000` | RWX | Uninitialized code region in the observed debug build |
| `.text` | `0x11000` | RX | Executable instructions; normally not writable |
| `.rdata` | `0x19000` | R | Read-only constants and related data |
| `.data` | `0x1C000` | RW | Mutable initialized data |
| `.pdata` | `0x1D000` | R | x64 exception/unwind information |
| `.idata` | `0x20000` | R | Import-related data |
| `.reloc` | `0x24000` | R, discardable | Base relocation information |

These are PE header characteristics, not an independent measurement of runtime page protection. The RWX `.textbss` section may reflect incremental linking in the debug build; it is not evidence of malicious behavior by itself.

### RVA and ASLR

An RVA is an offset relative to an image base, not a raw file offset or an absolute memory address.

```text
Virtual address = actual loaded image base + RVA

Run 1: 0x00007ffadb420000 + 0x11000 = 0x00007ffadb431000
Run 2: 0x00007ffb4f540000 + 0x11000 = 0x00007ffb4f551000
```

The loaded base changed between runs, while the `.text` RVA remained constant for the same binary. The observed PE image size was `0x25000` (148 KiB), and its entry-point RVA was `0x11276`. The optional header's image base should not be assumed to equal the actual mapping address; the debugger module list provides the runtime base.

Disassembly at the second `.text` address showed `INT 3` bytes followed by jump instructions, consistent with possible debug padding and linker-generated thunks. Their precise origin was not independently verified.

### Unloading observation

At `FreeLibrary` entry, RCX contained `0x00007ffb4f540000`. The DLL emitted its detach debug message, EAX returned `1` (success), and a later `lm m DemoDLL` no longer listed the module. A subsequent return from `main` produced EAX = 0, which was the program exit value, not the `FreeLibrary` result.

## 5. Procmon investigation

The custom loader's file and image activity was inspected using process-name and DLL-path filters.

Observed operations included `CreateFile`, `QueryBasicInformationFile`, `CloseFile`, `CreateFileMapping` and `Load Image`. The DLL was found in the executable directory during this capture. The `Load Image` event reported base `0x7ffd80fd0000` and image size `0x25000`, consistent with the PE image size observed in WinDbg.

The captured stack included user-mode loader functions and kernel mapping functions such as `NtMapViewOfSection`. This illustrates the user-mode/kernel-mode boundary: the loader requests privileged virtual-memory mapping services from the OS kernel. A Procmon stack is a snapshot of a specific operation, not a complete execution trace or proof that `DllMain` completed successfully.

<img width="772" height="665" alt="image" src="https://github.com/user-attachments/assets/25762ede-e636-4b63-baa6-4f1bc9273dee" />

<img width="774" height="664" alt="image" src="https://github.com/user-attachments/assets/58cc4df9-575f-4a68-8915-265a19ad253a" />


## 6. Sysmon baseline observation

A normal load of the custom unsigned demonstration DLL produced Event ID 7 on November 28, 2026, at 09:29:08.140 UTC.

| Field | Observed value |
|---|---|
| Image | `loader.exe` |
| ImageLoaded | `DemoDLL.dll` |
| Signed | `false` |
| SignatureStatus | `Unavailable` |
| ProcessId | `8384` |

<img width="1852" height="976" alt="image" src="https://github.com/user-attachments/assets/04a13dca-392a-4e90-9332-09acfbd82239" />


This illustrates that an unsigned library load alone is insufficient to establish malicious activity. It is a generic benign example, not a baseline for the Notepad++ updater.

The laboratory's image-load collection included unsigned images and images in Temp or AppData. Consequently, the absence of an event does not establish the absence of a module load.

## 7. Controlled emulation and static evidence

Atomic Red Team T1574.001 Test #4 was used to observe a signed updater loading a test library. Before execution, Authenticode and SHA-256 checks established the following reference evidence:

| File | Authenticode result | SHA-256 |
|---|---|---|
| `GUP.exe` | Valid (Notepad++) | `B94A58C21019D2CE2D1AB6C5A4D6229A88DD71C486C31F94C6C566E792DF7378` |
| `libcurl.dll` | NotSigned | `3C6B09F5B81B9A7C973B0C7730A6362F2F19EFB585FFF9760834DE94DB664FE0` |

The executable's signature does not transfer trust to a library it loads. Hashes establish file identity for evidence reconciliation, not general behavioral detection.

An initial test attempt failed because the test definition referenced an outdated directory. The final captured run contains successful image-load and process-creation telemetry. The internal function responsible for the test library's behavior was not reverse-engineered.

## 8. Telemetry investigation

The exported Sysmon EVTX was converted to structured JSON by extracting each event's XML `EventData` fields. The supplied JSON contains **154 events**, including 13 process-creation events and six image-load events.

### Verified timeline (UTC, November 29, 2026)

| UTC time | Event ID | Record ID | Observation |
|---|---:|---:|---|
| 10:27:55.650 | 1 | 5648946 | Command interpreter started by PowerShell |
| 10:27:55.846 | 1 | 5648953 | Updater process created |
| 10:27:55.891 | 7 | 5648954 | Updater loaded the test library |
| 10:27:55.943 | 1 | 5648956 | Updater created a command interpreter |
| 10:27:56.228 | 1 | 5648960 | Calculator launcher created |
| 10:27:57.040 | 1 | 5648965 | Calculator application created |
| 10:28:02.609 | 5 | 5649049 | Updater terminated |

The test library's recorded SHA-256 matched the pre-execution reference. The image-load event and subsequent child-process event share the same initiating process identity through `ProcessGuid` and `ParentProcessGuid`. The recorded interval between the two events is 52 ms. This supports behavioral correlation; temporal proximity alone does not establish which internal function caused process creation.

Windows Error Reporting was also observed for updater PID 1248. The exact exception or failure reason was not established.

### Detection-relevant field semantics

| Field | Meaning |
|---|---|
| `Image` | Process associated with the event |
| `ImageLoaded` | Image loaded into the process |
| `Signed` | Signature indicator for the loaded image, not the host executable |
| `Hashes` | Identity of the file described by the event |
| `ProcessGuid` | Process instance identifier, useful for correlation |
| `ParentProcessGuid` | Parent instance identifier in process-creation telemetry |

## 9. Detection engineering findings

The strongest analytical approach combines library provenance, application context and subsequent process behavior. An unexpected child process is more informative when evaluated against the host application's expected functionality. The Calculator payload is laboratory-specific and should not be a required condition for a general detection.

Two experimental Sigma candidates were developed:

| Candidate | Scope | Severity |
|---|---|---|
| Unsigned DLL Loaded Outside Standard Installation Paths | Broad image-load anomaly | Medium |
| Unsigned DLL Load With Selected Library Names | Name-based image-load anomaly | Medium |

Both use the Windows `image_load` logsource. The first includes a DLL extension check and excludes standard installation path prefixes; the second evaluates a selected library-name list. Neither is sufficient by itself to prove side-loading. The first assumes a conventional C: installation layout, and its broad exclusions can suppress relevant activity. The second depends on the coverage and maintenance of its name list.

## 10. Validation results and limitations

The actual supplied JSON was parsed and the two candidates' matching predicates were evaluated programmatically against its six Event ID 7 records, using case-insensitive path comparisons.

| Candidate | Matching record IDs | Other image-load records matched |
|---|---|---:|
| Standard installation path anomaly | 5648954 | 0 |
| Selected library names | 5648954 | 0 |

This is a predicate-level test, not a native Sigma backend or Zircolite execution. The five other image-load events came from Calculator activity in the same capture. They are not an independent benign test corpus, and these results cannot establish a production false-positive rate or general recall.

Further limitations:

- No independent clean updater baseline or enterprise-scale negative data was evaluated.
- Sysmon image-load filtering limits observable coverage.
- The precise library entry-point execution path was not verified.
- The separate benign custom-loader example demonstrates why unsigned status alone is insufficient.
- Process correlation remains an analytical observation, not an implemented or validated correlation rule.
- Native detection-engine conversion and execution remain pending.

## 11. Key takeaways

- A DLL handle is not the DLL itself; it identifies the mapped module.
- RVA allows analysis of PE locations independently of the changing runtime base.
- Section characteristics describe intended access properties; runtime page protections require separate verification.
- WinDbg explains execution and memory state, Procmon provides operation-level observations, and Sysmon provides event telemetry for detection.
- An image-load event alone does not prove successful malicious execution.
- Detection quality depends on application context, telemetry coverage, carefully defined matching logic and independent validation.

## References

- [Microsoft — Dynamic-link library search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [Microsoft — PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Microsoft — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft — Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [MITRE ATT&CK — T1574.001](https://attack.mitre.org/techniques/T1574/001/)
- [Atomic Red Team — T1574.001](https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/T1574.001)
- [Sigma documentation](https://sigmahq.io/docs/)
