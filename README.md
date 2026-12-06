# Raw Stream Packet Analyzer (RSPA)

### Project Overview
**RSPA** is a low-level network monitoring and packet analysis suite built in pure **x86 (32-bit) Assembly** for Windows. It operates with zero hardcoded imports by dynamically resolving API functions at runtime via the Process Environment Block (**PEB**) and Export Address Table (**EAT**).

The architecture consists of three standalone binaries communicating over a Windows Named Pipe (`\\.\pipe\r_stream`).

### Architecture & Component Breakdown

1. **`orchestrator.asm` (Controller & IPC Server):**
   * Elevates process priority to `REALTIME_PRIORITY_CLASS` and pins thread execution to CPU Core 0 via `SetThreadAffinityMask`.
   * Initializes the `\\.\pipe\r_stream` named pipe server and spawns `sniffer.exe` and `analyst.exe` via `CreateProcessA`.

2. **`sniffer.asm` (Raw Packet Capture):**
   * Dynamically loads `ws2_32.dll` and initializes a raw IP socket (`SOCK_RAW`, `IPPROTO_IP`) to intercept live packets into a 2048-byte buffer.
   * Connects to `\\.\pipe\r_stream` and streams an 8-byte packet length header followed by the raw payload.

3. **`analyst.asm` (Stream Parser):**
   * Reads incoming stream data from standard input (`GetStdHandle` / `ReadFile`), parses the 8-byte size prefix to adjust stack allocation dynamically, and inspects packet protocol headers.

### Technical Highlights
* **Zero Import Address Table (IAT):** Resolves `kernel32.dll` and `ws2_32.dll` base addresses directly from `InInitializationOrderModuleList` (`fs:[0x30]`) with no static external dependencies.
* **Lightweight Binaries:** Compiled without standard C runtime libraries (`/NODEFAULTLIB`), keeping each executable compact.

### Compilation & Linking

#### Prerequisites
* **NASM** (Netwide Assembler)
* **Microsoft Linker (`link.exe`)** or **MinGW (`ld`)** targeting 32-bit Windows

#### Step 1: Assemble the Source Files
```bash
nasm -f win32 orchestrator.asm -o orchestrator.obj
nasm -f win32 sniffer.asm -o sniffer.obj
nasm -f win32 analyst.asm -o analyst.obj
```

#### Step 2: Link the Executables

**Using Microsoft Linker (`link.exe`):**
```bash
link.exe /SUBSYSTEM:WINDOWS /ENTRY:_start /NODEFAULTLIB /ALIGN:16 orchestrator.obj /OUT:orchestrator.exe
link.exe /SUBSYSTEM:WINDOWS /ENTRY:_start /NODEFAULTLIB /ALIGN:16 sniffer.obj /OUT:sniffer.exe
link.exe /SUBSYSTEM:CONSOLE /ENTRY:_start /NODEFAULTLIB /ALIGN:16 analyst.obj /OUT:analyst.exe
```

**Using MinGW Linker (`ld`):**
```bash
ld -m i386pe -e _start -s --subsystem windows orchestrator.obj -o orchestrator.exe
ld -m i386pe -e _start -s --subsystem windows sniffer.obj -o sniffer.exe
ld -m i386pe -e _start -s --subsystem console analyst.obj -o analyst.exe
```

### Usage
1. Place `orchestrator.exe`, `sniffer.exe`, and `analyst.exe` in the same directory.
2. Run `orchestrator.exe` with **Administrator privileges** (required by Windows for `SOCK_RAW` initialization).
