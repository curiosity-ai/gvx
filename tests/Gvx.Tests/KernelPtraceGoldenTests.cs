// Replays tests/golden/kernel/ptrace.txt
// (oracle/kernelgolden/kernel_ptrace_test.go): attach, seize, and traceme;
// signal-delivery, syscall, group, and event stops; register and memory
// access; listen and interrupt; detach, kill, and tracer exit.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

internal sealed partial class KernelTestFixture
{
    /// <summary>Adds each task's tracer to Dump.</summary>
    public bool Ptrace;

    // The C# twin of the oracle's kernelPtraceSyscalls.
    private static void AddPtraceSyscalls(Action<ulong, string, Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)>> add)
    {
        add(101, "ptrace", (t, a) =>
        {
            long req = (long)a[0].Value;
            var pid = new ThreadID(Int(a, 1));
            var addr = new Addr(a[2].Value);
            var data = new Addr(a[3].Value);
            if (req == Linux.PTRACE_ATTACH || req == Linux.PTRACE_SEIZE)
            {
                var aerr = t.PtraceAttach(req, pid, addr, data, out var ctrl);
                return (0, ctrl, aerr);
            }
            var err = t.Ptrace(req, pid, addr, data);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            byte[] Read(int n)
            {
                var b = new byte[n];
                if (t.CopyInBytes(data, b, out _) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("read tracer memory");
                }
                return b;
            }
            switch (req)
            {
                case Linux.PTRACE_PEEKTEXT or Linux.PTRACE_PEEKDATA or Linux.PTRACE_PEEKUSR or Linux.PTRACE_GETEVENTMSG or Linux.PTRACE_GETSIGMASK:
                    SetExtra(t, "word=" + X(BinaryPrimitives.ReadUInt64LittleEndian(Read(8))));
                    break;
                case Linux.PTRACE_GETREGS:
                    {
                        var b = Read(27 * 8);
                        string R(int i) => X(BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(i * 8)));
                        SetExtra(t, $"orig_rax={R(15)} rax={R(10)} rdi={R(14)} rsi={R(13)} rdx={R(12)} cs={R(17)} eflags={R(18)} ss={R(20)}");
                        break;
                    }
                case Linux.PTRACE_GETREGSET or Linux.PTRACE_SETREGSET:
                    {
                        var b = Read(16);
                        SetExtra(t, $"iov={Of(t).AltRel(BinaryPrimitives.ReadUInt64LittleEndian(b))},{X(BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8)))}");
                        break;
                    }
                case Linux.PTRACE_GETSIGINFO:
                    {
                        var b = Read(32);
                        int I(int off) => BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(off));
                        SetExtra(t, string.Create(CultureInfo.InvariantCulture, $"si={I(0)},{I(4)},{I(8)},{I(16)},{I(20)}"));
                        break;
                    }
            }
            return (0, null, Errno.NOERRNO);
        });
    }

    // The C# twin of the oracle's ptraceOp: "ptrace tid req pid addr data".
    private bool PtraceOp(string[] fs)
    {
        if (fs[0] != "ptrace")
        {
            return UsertrapOp(fs);
        }
        var args = new ulong[5];
        for (int i = 0; i < args.Length; i++)
        {
            args[i] = AddrOperand(fs[1 + i]);
        }
        Syscall((int)args[0], 101, args[1], args[2], args[3], args[4]);
        return true;
    }

    private void DumpPtrace(KTask t, StringBuilder sb)
    {
        if (Ptrace && t.Tracer() is { } tracer)
        {
            sb.Append(CultureInfo.InvariantCulture, $" tr={K.TaskSet()!.Root.IDOfTask(tracer).Value}");
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelPtraceGoldenTests
{
    [Fact]
    public void PtraceMatchesGo()
    {
        if (OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
            System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096)
        {
            KernelTestFixture.Replay("ptrace.txt", bubble: false, cpu: false, ptrace: true);
        }
    }
}
