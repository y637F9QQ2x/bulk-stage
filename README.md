# BulkStage

Single-syscall VA enumeration combined with PSS (Process Snapshotting) clone-based
file extraction. Retrieves a file-backed image from a target process's virtual
address space without issuing any file I/O operations and without the multi-call
NtQueryVirtualMemory scan loop that EDR heuristics flag as memory reconnaissance.

## How It Works

BulkStage chains three undocumented or under-documented behaviors in the Windows
Process Snapshotting and Virtual Address subsystems:

**1. NtPssCaptureVaSpaceBulk - single-syscall VA enumeration**

Available since Windows 10 20H1 (build 19041), NtPssCaptureVaSpaceBulk performs
a bulk query of a process's entire virtual address layout in a single syscall
transition. It accepts MEMORY_BULK_INFORMATION_FLAG_BASIC (0x1) and returns an
array of MEMORY_RANGE_ENTRY structures (VirtualAddress + SizeInBytes) for all
committed regions. This replaces the conventional NtQueryVirtualMemory loop
pattern (hundreds of sequential calls stepping through the VA space), which
generates a distinctive telemetry pattern that EDRs correlate as memory scanning
behavior.

**2. NtQueryVirtualMemory with MemoryImageInformation (info class 6)**

For each VA region returned by the bulk query, MemoryImageInformation (class 6)
returns MEMORY_IMAGE_INFORMATION containing ImageBase, SizeOfImage, and ImageFlags
(including ImageSigningLevel). This identifies file-backed MEM_IMAGE regions
without touching the PEB or walking the Ldr module list. The conventional PEB
module list traversal generates a recognizable cross-process read pattern
(NtReadVirtualMemory on PEB -> Ldr -> InMemoryOrderModuleList entries), while
the MemoryImageInformation approach uses a single NtQueryVirtualMemory call per
region.

**3. PssNtCaptureSnapshot(PSS_CAPTURE_VA_CLONE) - CoW clone extraction**

PssNtCaptureSnapshot with the PSS_CAPTURE_VA_CLONE flag creates a copy-on-write
clone of the target process's virtual address space as an ephemeral "minimal
process." NtReadVirtualMemory on the clone process extracts image content from
memory-mapped regions. This path generates no filesystem minifilter callbacks
because the data is read from virtual memory, not from files. Any kernel-level
read telemetry references the ephemeral clone PID rather than the original target
process. The read-only clone flag (PSS_CAPTURE_VA_CLONE_READ_ONLY, 0x80000)
ensures minimal privilege.

All module and export resolution uses PEB InMemoryOrderModuleList walk with DJB2
hash comparison (zero plaintext strings). NT syscalls dispatch via Hell's Hall
(Tartarus Gate fallback) + indirect gadget + return-address spoofing.

## Usage

### Cobalt Strike (inline-execute)

```
# Extract first discovered image (auto-detect base address)
inline-execute bulk_stage.x64.o <pid> 0 0 0

# Extract specific image at base address 0x00007FF612340000
inline-execute bulk_stage.x64.o <pid> 0x7FF6 0x12340000 0

# Extract with download filename header
inline-execute bulk_stage.x64.o <pid> 0 0 1
```

### COFFLoader64 (standalone)

```
COFFLoader64.exe go bulk_stage.x64.o <packed_args>
```

Arguments must be packed in Cobalt Strike BOF argument format. Use a BOF
argument packer or the `bof_pack` utility.

### cli4bofs (standalone)

```
cli4bofs exec bulk_stage.x64.o <packed_args>
```

Same packed argument format as COFFLoader64.

## Arguments

| Position | Type  | Description                                              |
|----------|-------|----------------------------------------------------------|
| 1        | int   | Target process ID                                        |
| 2        | int   | Target image base address, high 32 bits (0 = auto)       |
| 3        | int   | Target image base address, low 32 bits (0 = auto)        |
| 4        | short | Output mode: `0` = raw, `1` = download (filename header) |

**Output modes:**

- **0 (raw)**: Reads the target image from the PSS clone and outputs raw bytes
  via `BeaconOutput`. Final status line: `ok base=<addr> read=<bytes>`.
- **1 (download)**: Same as raw, but prefixes output with a `staged.bin` filename
  header line for C2 frameworks that parse download headers.

When both base address DWORDs are 0, the first MEM_IMAGE region discovered by
the bulk VA query is selected. To target a specific module, provide the image
base address split into high and low 32-bit halves.

## OPSEC Profile

### ETW-TI Kernel Events Generated

| Event                   | Generated? | Notes                                                             |
|-------------------------|------------|-------------------------------------------------------------------|
| `ALLOCVM_REMOTE`        | No         | No remote memory allocation performed                             |
| `WRITEVM_REMOTE`        | No         | No `NtWriteVirtualMemory` calls                                   |
| `PROTECTEXECVM`         | No         | No memory protection changes; no executable pages allocated        |
| `MapViewRemote`         | No         | No remote section mapping                                         |
| `SetContextThread`      | No         | No thread context manipulation                                    |
| `QueueApcThread`        | No         | No APC usage                                                      |
| `EtwTiLogReadWriteVm`   | Indirect   | NtReadVirtualMemory on the clone generates read telemetry, but the target is the ephemeral clone PID, not the original process |

**Key property**: The PSS snapshot clone creation and VA bulk query do not have
dedicated ETW-TI events. The NtReadVirtualMemory call targets the ephemeral
clone process, so any read-VM telemetry is attributed to a short-lived PID that
carries no meaningful process context for EDR correlation.

### Minifilter IRPs Generated

| IRP              | Generated? | Context                                                |
|------------------|------------|--------------------------------------------------------|
| `IRP_MJ_CREATE`  | No         | No file open or create operations                      |
| `IRP_MJ_READ`    | No         | Data extracted from virtual memory, not files           |
| `IRP_MJ_WRITE`   | No         | No file write operations                               |

**Zero minifilter IRPs are generated.** The entire extraction path operates on
virtual memory through the PSS clone. No file handles are opened, no file I/O
is performed.

### Kernel Callbacks Triggered

| Callback                              | Triggered? | Notes                                                                 |
|---------------------------------------|------------|-----------------------------------------------------------------------|
| `ObRegisterCallbacks` (process)       | Yes        | NtOpenProcess on target triggers process handle creation callbacks     |
| `PsSetCreateProcessNotifyRoutine`     | Possibly   | PSS VA clone creates a minimal process; may trigger process callbacks  |
| `PsSetCreateThreadNotifyRoutine`      | No         | No thread creation                                                    |
| `PsSetLoadImageNotifyRoutine`         | No         | No image loading                                                      |
| `CmRegisterCallbackEx`               | No         | No registry operations                                                |

### Handle Access Masks Used

| Object          | Access Mask                                              |
|-----------------|----------------------------------------------------------|
| Process handle  | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` (0x0410)  |

No `PROCESS_ALL_ACCESS`, no `PROCESS_VM_WRITE`, no `PROCESS_VM_OPERATION`.
The access mask is read-only and uses the minimum required rights for PSS
snapshot creation and VA bulk query. The process handle is closed after the
PSS snapshot is created.

### User-Mode Hook Evasion Status

- **Indirect syscalls**: NtOpenProcess, NtReadVirtualMemory, NtQueryVirtualMemory,
  and NtClose dispatch through indirect syscall gadgets (`syscall; ret` sequence)
  within legitimate `ntdll.dll` code. SSN resolution uses Hell's Hall (Tartarus
  Gate fallback) at runtime.
- **Return-address spoofing**: Applied to all indirect syscall dispatches.
- **Module/export resolution**: PEB `InMemoryOrderModuleList` walk with DJB2 hash
  comparison. Zero plaintext API name or DLL name strings in the binary.
- **DFR symbol removal**: No `NTDLL$Nt*` or other DFR symbols in the COFF object.
  Stripped with `objcopy --strip-unneeded`.
- **Non-syscall API resolution**: PSS APIs (PssNtCaptureSnapshot, PssNtQuerySnapshot,
  PssNtFreeSnapshot) and NtPssCaptureVaSpaceBulk are resolved by export hash and
  called directly. These are high-level ntdll routines, not syscall stubs, so they
  do not pass through the standard Nt* stub prologues where EDR inline hooks are
  placed. User-mode hooks on these specific exports are uncommon.

### Known Sigma Rule Mappings

No known Sigma rules or public detection logic specifically target the
combination of NtPssCaptureVaSpaceBulk + PSS VA clone for image extraction.

**Potential detection surfaces** (for accurate assessment):

- `ObRegisterCallbacks` observing `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`
  handle creation on sensitive processes (high false positive rate due to
  legitimate tooling using the same mask)
- PSS snapshot creation is observable via kernel object enumeration; the clone
  process exists briefly as a minimal process
- NtPssCaptureVaSpaceBulk is a relatively uncommon export; its usage could be
  fingerprinted by monitoring ntdll export calls, though this requires deep
  user-mode instrumentation
- Behavioral correlation: a process opening another process handle, creating a
  PSS snapshot, then reading from the clone is a distinctive sequence, but each
  individual step is benign and used by legitimate diagnostics tools
- Memory forensics examining the calling process's heap for extracted image
  content (PE headers in MEM_PRIVATE regions)

## Compatibility

| Windows Build                                | Status              |
|----------------------------------------------|---------------------|
| Windows 11 Insider Preview Dev (29728)       | Tested              |
| Windows 11 24H2 (26100)                     | Expected compatible |
| Windows 11 23H2 (22631)                     | Expected compatible |
| Windows 10 22H2 (19045)                     | Expected compatible |
| Windows 10 20H1 (19041)                     | Minimum required    |

NtPssCaptureVaSpaceBulk was introduced in Windows 10 20H1 (build 19041). Earlier
builds do not export this function and will fail at API resolution. The PSS
snapshot APIs (PssNtCaptureSnapshot, PssNtQuerySnapshot, PssNtFreeSnapshot) are
available on all Windows 10 and Windows 11 builds, but the VA_CLONE capture flag
requires Windows 10 or later.

**Build 29728+ entry format change**: Starting with build 29728, the bulk VA
query returns 48-byte entries (full MEMORY\_BASIC\_INFORMATION structures) instead
of the original 16-byte entries (VirtualAddress + SizeInBytes). The BOF detects
this automatically via PEB.OSBuildNumber and parses entries accordingly. The 48-byte
format includes State, Protect, and Type fields per region, allowing MEM\_IMAGE
identification without per-region NtQueryVirtualMemory calls.

x64 only. x86 is not supported.

## Build

Requires MinGW-w64 (x86\_64-w64-mingw32-gcc) from MSYS2.

```
cd src/bulk-stage
make            # Build bulk_stage.x64.o
make verify     # Check for CRT helpers, DFR symbols, sensitive strings
make clean      # Remove build artifacts
```

The `verify` target confirms:
- No CRT helper relocations (`__chkstk_ms`, `__udivdi3`, etc.)
- No DFR symbols (`NTDLL$*`, `KERNEL32$*`)
- No plaintext sensitive strings (API names, DLL names)
- `.rdata` section contents (manual inspection)

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
