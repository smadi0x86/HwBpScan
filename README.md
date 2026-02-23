# HwBpScan

Scan running processes for active hardware breakpoints (DR0-DR7) on x64. Detects HWBP-based API hooking used to bypass AV/EDR by intercepting `ntdll.dll` syscall stubs.

<p align="center">
  <img src="output.png" alt="hwbpscan output" width="400">
</p>

## How it works

Enumerates threads via `CreateToolhelp32Snapshot`, reads debug registers with `GetThreadContext(CONTEXT_DEBUG_REGISTERS)`, decodes DR7 per Intel SDM Vol 3B 17.2.4, resolves addresses to `module+offset`.

## References

- *Hardware Breakpoints for Malware* by rad98: Black Mass Halloween 2022
