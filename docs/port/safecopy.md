# Fault Recovery for Sentry Copies (`pkg/safecopy`)

Go's Sentry copies application and host memory through `pkg/safecopy`. Its assembly routines (`memcpy`, `memclr`, and four atomics) run under a SIGSEGV and SIGBUS handler. The handler recognizes a fault inside a routine and makes the routine return the fault address and signal. Callers turn the result into `EFAULT`, or into SIGBUS for the application. Without this, a copy from a host mapping past the end of a file kills the whole sandbox.

The port does the same on linux/amd64 through `Gvx.Interop.SafecopyHost`. Other hosts keep the direct managed copies (see `docs/port/divergences.md`, rows `safecopy`).

## Pieces

| Piece | Where |
| :--- | :--- |
| Routines and handler, as position-independent x86-64 code | `src/Gvx.Interop/Native/safecopy_amd64.S` |
| Bytes and symbol offsets | `src/Gvx.Interop/Generated/SafecopyThunkAmd64.g.cs`, written by `scripts/safecopy-thunk.sh` (run by `scripts/gen.sh`) |
| Installation, calls, and Go's retry logic (`copyIn`, `copyOut`, `copyN`, `zeroOut`) | `src/Gvx.Interop/SafecopyHost.cs` |
| `pkg/safecopy` API with Go's error types | `src/Gvx.Memory/Safecopy/Safecopy.cs` |
| `pkg/safemem` copies, zeroing, and atomics (`Errno` results) | `src/Gvx.Memory/Block.cs` |

## Installation

`SafecopyHost` installs itself in its static constructor. The runsc and Sentry entry points call `SafecopyHost.EnsureInstalled()` first, as Go installs the handlers in `init`. This must happen before seccomp filters or host lockdown forbid executable mappings.

1. Map one anonymous page read-write and copy the code into it.
2. Read the current SIGSEGV and SIGBUS actions with raw `rt_sigaction(2)`. The kernel `struct sigaction` on x86-64 is handler, flags, restorer, mask.
3. Store the two previous handlers and the ERMS bit (CPUID leaf 7, EBX bit 9) in data slots at the end of the code.
4. `mprotect` the page read-execute.
5. Replace each action. If the previous handler is a function, keep its flags, restorer, and mask, and add `SA_SIGINFO`, as Go's `sighandling.ReplaceSignalHandler` does. If it is `SIG_DFL` or `SIG_IGN`, install `SA_SIGINFO | SA_ONSTACK | SA_RESTORER` with the page's own restorer (`rt_sigreturn`).

`GVX_SAFECOPY_DISABLE=1` skips installation. Tests and benchmarks use it to compare against the managed path.

## The Handler

The handler takes the kernel's `(sig, siginfo, ucontext)`.

* It recovers only faults the kernel raised (`si_code > 0`) whose `rip` lies in `[sc_begin, sc_end)`, the range of the six routines.
* For such a fault it writes the fault address (`si_addr`) to the saved `r10`, the signal number to the saved `r11`, and a fixup address to the saved `rip`, then returns. The kernel's `rt_sigreturn` resumes at the fixup. The routines are leaves that touch neither the stack nor `r10` and `r11`, so the common fixup (`mov rax, r10; mov rdx, r11; ret`) returns to the caller with the result in `rax:rdx`.
* A fault on `REP MOVSB` or `REP STOSB` resumes in the 16-byte loops from the registers the string instruction left, because fast-string progress can lag the fault by more than one register. The loops then fault again within 16 bytes of the fault, as Go's routines do. Go's `memclr` restarts its `REP STOSB` the same way.
* Any other signal jumps to the previous handler with `rdi`, `rsi`, `rdx`, and `rsp` unchanged. The previous handler sees exactly what the kernel delivered, on the stack the kernel chose.
* If the previous action was `SIG_DFL` or `SIG_IGN`, the handler resets the action to `SIG_DFL` and returns. The faulting instruction runs again and the default action ends the process, as it would have without the handler.

## Interaction with the .NET Runtime

* **CoreCLR (JIT).** The PAL installs SIGSEGV and SIGBUS handlers with `SA_SIGINFO | SA_ONSTACK` during start-up, before any managed code runs. The safecopy handler replaces them and chains to them. Managed null dereferences still become `NullReferenceException`; stack overflow still ends the process with the runtime's message, since `SA_ONSTACK` and the alternate stacks are unchanged. The PAL treats a fault in code it does not know as fatal: it restores its previous action and returns. Without the safecopy handler, a fault in the routines would therefore kill the process.
* **Native AOT.** The runtime installs a SIGSEGV handler, but none for SIGBUS. SIGSEGV chains as under CoreCLR. A SIGBUS outside the routines takes the `SIG_DFL` path and ends the process with SIGBUS, as before.
* **Signal masks and stacks.** The kept mask and flags are the runtime's, so the signals blocked while a handler runs, and the choice of the alternate stack, are unchanged. The handler needs no stack except 40 bytes on the `SIG_DFL` path.
* **GC.** Copies under 16 KiB call the routines with `SuppressGCTransition`. They run in cooperative mode like the managed copies they replace, and a GC waits for them. Longer copies use a normal transition, so a long copy, or a page fault that waits for I/O, does not hold up a collection. Managed spans are pinned with `fixed` for the call.
* **Runtime signals.** The GC's activation signal may interrupt a routine. The runtime finds an unknown instruction pointer and returns, as for any native code.
* **Later handler changes.** The runtime does not replace SIGSEGV or SIGBUS actions after start-up. Code that does must chain to the safecopy handler.

`SafecopyProbeTests` runs `tools/Gvx.SafecopyProbe.Cli` under the JIT and as a Native AOT binary. It checks that recovered faults and managed null dereferences interleave, and that SIGBUS, SIGSEGV, and stack overflow outside the routines end the process with the same status with and without the handler.

## Semantics

`SafecopyHost.CopyIn`, `CopyOut`, `Copy`, and `ZeroOut` follow `safecopy_unsafe.go`. After a fault they copy again from 16 bytes before the fault up to it, so the count ends exactly at the fault. `SafecopyFaultGoldenTests` replays the Go package on a truncated memfd mapping (SIGBUS) and a `PROT_NONE` page (SIGSEGV): counts, error addresses, and the bytes on both sides. Kernel paths receive `GoErr.SafecopySegv` and `GoErr.SafecopyBus`. Memory manager I/O maps them to `EFAULT`, a copy-on-write break turns SIGBUS into a SIGBUS for the application, and fork's copy turns it into `EHWPOISON`, as in Go.

## Performance

`BenchmarkSafecopyPages` (`oracle/bench_safecopy_test.go`) and its twin `SafecopyPagesBench` copy between page-aligned anonymous mappings. Back-to-back runs on the shared 4-core host gave these medians in ns/op. "Managed" is the same benchmark with `GVX_SAFECOPY_DISABLE=1`, the managed copies the port used before.

| Benchmark | Go | C# | C# managed |
| :--- | ---: | ---: | ---: |
| `CopyIn/4K` | 49.8 | 24.9 | 30.0 |
| `CopyIn/64K` | 1497 | 1443 | 1540 |
| `CopyOut/4K` | 56.0 | 24.5 | 28.6 |
| `CopyOut/64K` | 1593 | 1417 | 1722 |
| `Copy/4K` | 51.9 | 20.5 | 37.3 |
| `Copy/64K` | 1636 | 1412 | 1683 |
| `ZeroOut/4K` | 27.6 | 20.0 | 30.0 |
| `ZeroOut/64K` | 1407 | 1089 | 1102 |

`REP MOVSB` and `REP STOSB` (with ERMS and FSRM) beat both Go's 16-byte loops and the managed copies at these sizes. None of the paths allocate (`SafecopyFaultGoldenTests.CopiesDoNotAllocate`).

## Not Done

* linux/arm64: Go's `memcpy_arm64.s` and friends would need the same treatment; there is no arm64 machine here to test it.
* `CheckXstate` (XRSTOR probe on restore) is not ported.
* Windows and macOS: Go has no fault recovery there either (`safecopy_xplat.go`).
