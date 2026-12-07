# rspa (raw stream packet analyzer)

a network packet sniffer written in x86 (32-bit) assembly for windows, resolving api functions dynamically from `kernel32.dll` and `ws2_32.dll` at runtime.

## how it works

uses three small programs that talk to each other through a windows named pipe (`\\.\pipe\r_stream`):

- `orchestrator.asm` sets real-time priority, pins to cpu core 0, creates the pipe, and launches the others.
- `sniffer.asm` opens a raw socket (`SOCK_RAW`, `IPPROTO_IP`) to capture live packets into a buffer and forwards them with an 8-byte header.
- `analyst.asm` reads the stream, adjusts the stack, and inspects protocol headers.

## build and run

assemble with `nasm`:

    nasm -f win32 orchestrator.asm -o orchestrator.obj
    nasm -f win32 sniffer.asm -o sniffer.obj
    nasm -f win32 analyst.asm -o analyst.obj

link using `link.exe` or `ld` (see source repository for full linker flags). run `orchestrator.exe` as administrator.
