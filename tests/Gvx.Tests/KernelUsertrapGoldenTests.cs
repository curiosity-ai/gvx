// Replays tests/golden/kernel/usertrap.txt
// (oracle/kernelgolden/kernel_usertrap_test.go): the systrap UsertrapState
// against kernel tasks, and the iovec, string, and I/O sequence helpers of
// task_usermem.go.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

internal sealed partial class KernelTestFixture
{
    private readonly Dictionary<int, UsertrapState> _usertraps = [];

    private static Addr UsertrapTable(KTask t) =>
        t.MemoryManager()!.FindVMAByName(new AddrRange(new Addr(0x60000), new Addr(0x70000)), "[usertrap]", out Addr addr, out _) == Errno.NOERRNO
            ? addr
            : default;

    private static string UsertrapErr(Exception? err) => err is null ? "<nil>" : err.Message;

    private static string Bool(bool b) => b ? "true" : "false";

    // The C# twin of the oracle's altRel.
    internal string AltRel(ulong a) =>
        _alt.Value != 0 && a >= _alt.Value && a < _alt.Value + 16 * PageSize ? "a+" + X(a - _alt.Value) : X(a);

    // The C# twin of the oracle's kernelFmtRanges.
    private static string FmtRanges(AddrRangeSeq ars)
    {
        var parts = new List<string>();
        long n = ars.NumBytes;
        for (; !ars.IsEmpty; ars = ars.Tail())
        {
            var ar = ars.Head();
            parts.Add($"{s_current!.AltRel(ar.Start.Value)}:{X(ar.Length())}");
        }
        return $"[{string.Join(' ', parts)}] n={X((ulong)n)}";
    }

    // The C# twin of the oracle's kernelUsermemSyscalls.
    private static void AddUsermemSyscalls(Action<ulong, string, Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)>> add)
    {
        add(1017, "iovecs", (t, a) =>
        {
            var addr = new Addr(a[0].Value);
            var err = Int(a, 2) != 0
                ? t.SingleIOSequence(addr, (long)a[1].Value, default, out var seq)
                : t.IovecsIOSequence(addr, Int(a, 1), default, out seq);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            SetExtra(t, FmtRanges(seq.Addrs));
            return (0, null, Errno.NOERRNO);
        });
        add(1018, "strin", (t, a) =>
        {
            var err = t.CopyInString(new Addr(a[0].Value), Int(a, 1), out var str);
            SetExtra(t, "s=" + GoText.Quote(str.Span));
            return ((ulong)str.Length, null, err);
        });
        add(1019, "vecin", (t, a) =>
        {
            var err = t.CopyInVector(new Addr(a[0].Value), Int(a, 1), Int(a, 2), out var v);
            string parts = v is null ? "" : string.Join(' ', v.Select(e => GoText.Quote(e.Span)));
            SetExtra(t, $"v=[{parts}] nil={Bool(v is null)}");
            return ((ulong)(v?.Count ?? 0), null, err);
        });
        add(1020, "iovout", (t, a) =>
        {
            AddrRange[] ars =
            [
                new(new Addr(a[1].Value), new Addr(a[1].Value + a[2].Value)),
                new(new Addr(a[3].Value), new Addr(a[3].Value + a[4].Value)),
            ];
            return (0, null, t.CopyOutIovecs(new Addr(a[0].Value), AddrRangeSeq.FromSlice(ars)));
        });
    }

    // The C# twin of the oracle's usertrapOp.
    private bool UsertrapOp(string[] fs)
    {
        ulong N(int i) => AddrOperand(fs[i]);
        switch (fs[0])
        {
            case "iov":
                Syscall((int)N(1), 1017, N(2), N(3), 0);
                return true;
            case "sio":
                Syscall((int)N(1), 1017, N(2), N(3), 1);
                return true;
            case "strin":
                Syscall((int)N(1), 1018, N(2), N(3));
                return true;
            case "vecin":
                Syscall((int)N(1), 1019, N(2), N(3), N(4));
                return true;
            case "iovout":
                Syscall((int)N(1), 1020, N(2), N(3), N(4), N(5), N(6));
                return true;
            case "utnew" or "utpatch" or "utfault" or "utrewind" or "utunpatch" or "utshow" or "utcode" or "utdisable":
                break;
            default:
                return false;
        }
        int id = (int)N(1), tid = (int)N(2);
        Run(tid, t =>
        {
            var ac = (Amd64Context)t.Arch();
            var mm = t.MemoryManager()!;
            _usertraps.TryGetValue(id, out var s);
            string Rel(ulong a)
            {
                ulong table = UsertrapTable(t).Value;
                if (table != 0 && a >= table && a < table + 0x10000)
                {
                    return "T+" + X(a - table);
                }
                if (a >= _alt.Value && a < _alt.Value + 16 * PageSize)
                {
                    return "a+" + X(a - _alt.Value);
                }
                return X(a);
            }
            switch (fs[0])
            {
                case "utnew":
                    _usertraps[id] = new UsertrapState(fs[3] == "1");
                    Out.Add($"  ut {id} disabled={Bool(_usertraps[id].Disabled())}");
                    break;
                case "utdisable":
                    s!.Disable();
                    Out.Add($"  ut {id} disabled={Bool(s.Disabled())}");
                    break;
                case "utcode":
                    {
                        byte[] code = [0xb8, 0, 0, 0, 0, 0x0f, 0x05];
                        BinaryPrimitives.WriteUInt32LittleEndian(code.AsSpan(1), (uint)N(4));
                        if (t.CopyOutBytes(new Addr(N(3)), code, out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("utcode");
                        }
                        break;
                    }
                case "utpatch":
                    {
                        ac.Regs.Rip = N(3) + 7;
                        ac.Regs.Rax = N(4);
                        ac.Regs.Orig_rax = N(4);
                        var err = s!.PatchSyscall(t, ac, mm);
                        Out.Add($"  ut {id} patch err={UsertrapErr(err)}");
                        break;
                    }
                case "utfault":
                    {
                        ac.Regs.Rip = N(3);
                        ac.Regs.Rax = N(4);
                        ac.Regs.Orig_rax = 0;
                        var err = s!.HandleFault(t, ac, mm);
                        Out.Add($"  ut {id} fault err={UsertrapErr(err)} ip={Rel(ac.Regs.Rip)} rax={X(ac.Regs.Rax)} orig_rax={X(ac.Regs.Orig_rax)}");
                        break;
                    }
                case "utrewind":
                    {
                        ulong ip = fs[3] == "T" ? UsertrapTable(t).Value + N(4) : N(3);
                        var got = s!.RewindPC(t, new Addr(ip), mm, out var err);
                        Out.Add($"  ut {id} rewind {Rel(got.Value)} err={UsertrapErr(err)}");
                        break;
                    }
                case "utunpatch":
                    {
                        var err = s!.UnpatchSyscalls(t, mm);
                        Out.Add($"  ut {id} unpatch err={UsertrapErr(err)} disabled={Bool(s.Disabled())}");
                        break;
                    }
                case "utshow":
                    {
                        var code = new byte[7];
                        if (t.CopyInBytes(new Addr(N(3)), code, out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("utshow");
                        }
                        string line = $"  ut site {Convert.ToHexStringLower(code, 0, 3)} {Rel(BinaryPrimitives.ReadUInt32LittleEndian(code.AsSpan(3)))}";
                        var table = UsertrapTable(t);
                        if (table.Value == 0)
                        {
                            Out.Add(line + " table=none");
                            break;
                        }
                        var buf = new byte[256 * 80];
                        if (mm.CopyIn(t, table, buf, new IOOpts { IgnorePermissions = true }, out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("utshow table");
                        }
                        uint next = BinaryPrimitives.ReadUInt32LittleEndian(buf);
                        var traps = new List<string>();
                        for (ulong i = 1; i < next && i < 256; i++)
                        {
                            var e = buf.AsSpan((int)(i * 80), 80);
                            if (BinaryPrimitives.ReadUInt64LittleEndian(e) != table.Value + i * 80 + 8)
                            {
                                traps.Add(string.Create(CultureInfo.InvariantCulture, $"{i}:skip"));
                                continue;
                            }
                            traps.Add(string.Create(CultureInfo.InvariantCulture,
                                $"{i}:{Rel(BinaryPrimitives.ReadUInt64LittleEndian(e[40..]))}/{BinaryPrimitives.ReadUInt32LittleEndian(e[58..])}"));
                        }
                        Out.Add(string.Create(CultureInfo.InvariantCulture, $"{line} next={next} traps=[{string.Join(' ', traps)}]"));
                        break;
                    }
            }
        });
        return true;
    }
}

[Collection("KernelFixture")]
public sealed class KernelUsertrapGoldenTests
{
    [Fact]
    public void UsertrapMatchesGo()
    {
        if (OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
            System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096)
        {
            KernelTestFixture.Replay("usertrap.txt", bubble: false, cpu: false, ptrace: true);
        }
    }
}
