// Replays tests/golden/shm/trace.txt, written by oracle/golden_shm.go from
// the real pkg/sentry/kernel/shm code over a memfd-backed MemoryFile.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Shm;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Xunit;
using FileMode = Gvx.Abi.FileMode;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using PgallocCtx = Gvx.Sentry.Pgalloc.ContextID;
using ShmCtx = Gvx.Sentry.Kernel.Shm.ContextID;
using ShmRegistry = Gvx.Sentry.Kernel.Shm.Registry;
using ShmSeg = Gvx.Sentry.Kernel.Shm.Shm;

namespace Gvx.Tests;

public sealed class ShmGoldenTests
{
    private sealed class Handle(ShmSeg s)
    {
        public readonly ShmSeg S = s;
        public bool Attached;
        public AddrRange Ar;
        public bool Writable;
    }

    private sealed class Scenario : IDisposable
    {
        public MemoryFile Mf = null!;
        public Credentials[] Creds = null!;
        public IpcTestContext Ctx = null!;
        public ShmRegistry Reg = null!;
        public readonly List<Handle?> Hs = [];

        public void Dispose() => Mf.Destroy();
    }

    private static string B(bool b) => b ? "true" : "false";

    private static void Idle(Scenario sc) => Assert.Equal(Errno.NOERRNO, sc.Mf.WaitReleaserIdle(TestContext.Current.CancellationToken));

    private static int H(string s) => int.Parse(s.AsSpan(1), CultureInfo.InvariantCulture);

    [Fact]
    public void Trace()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        string[] lines = Golden.Lines("shm", "trace.txt");
        Scenario? sc = null;
        var outp = new List<string>();
        int i = 0, ops = 0;
        try
        {
            while (i < lines.Length)
            {
                string line = lines[i++];
                outp.Clear();
                Run(ref sc, line.Split(' '), outp);
                foreach (string o in outp)
                {
                    Assert.True(i < lines.Length, $"missing output for {line}");
                    Assert.Equal(lines[i], o);
                    i++;
                }
                Assert.True(i >= lines.Length || !lines[i].StartsWith("= ", StringComparison.Ordinal), $"unconsumed output after {line}");
                ops++;
            }
        }
        finally
        {
            sc?.Dispose();
        }
        Assert.True(ops > 3000);
    }

    private static void Run(ref Scenario? scn, string[] f, List<string> o)
    {
        if (f[0] == "scenario")
        {
            scn?.Dispose();
            var s = new Scenario
            {
                Mf = PgallocGoldenTests.NewFile(false, MemoryLocked.NewMemoryLocked()),
                Creds = IpcTestContext.MakeCreds(),
            };
            s.Ctx = new IpcTestContext { Creds = s.Creds[0] };
            s.Ctx.Clock.Store(KtimePkg.FromNanoseconds(long.Parse(f[2], CultureInfo.InvariantCulture)));
            s.Ctx.Extra[PgallocCtx.CtxMemoryFile] = s.Mf;
            s.Ctx.Extra[ShmCtx.CtxDeviceID] = uint.Parse(f[3], CultureInfo.InvariantCulture);
            s.Reg = new ShmRegistry(s.Creds[0].UserNamespace);
            scn = s;
            return;
        }
        Scenario sc = scn!;
        IpcTestContext ctx = sc.Ctx;
        switch (f[0])
        {
            case "as":
                ctx.Creds = sc.Creds[Array.IndexOf(IpcTestContext.CredNames, f[1])];
                return;
            case "tick":
                ctx.Clock.Add(long.Parse(f[1], CultureInfo.InvariantCulture));
                return;
            case "tgid":
                ctx.Tgid = int.Parse(f[1], CultureInfo.InvariantCulture);
                ctx.HasTgid = ctx.Tgid != 0;
                return;
            case "shmget":
                {
                    Errno err = sc.Reg.FindOrCreate(ctx, int.Parse(f[7]), int.Parse(f[1]), ulong.Parse(f[2]), (FileMode)Convert.ToUInt32(f[3], 8),
                        f[4] == "1", f[5] == "1", f[6] == "1", out ShmSeg? s);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                        return;
                    }
                    sc.Hs.Add(new Handle(s!));
                    o.Add($"= h{sc.Hs.Count - 1} id={s!.ID()} eff={s.EffectiveSize()} refs={s.ReadRefs()}");
                    return;
                }
            case "shmfind":
                {
                    ShmSeg? s = sc.Reg.FindByID(int.Parse(f[1]));
                    if (s is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    sc.Hs.Add(new Handle(s));
                    o.Add($"= h{sc.Hs.Count - 1} refs={s.ReadRefs()}");
                    return;
                }
            case "shmstat":
                {
                    ShmSeg s = sc.Hs[H(f[1])]!.S;
                    Errno err = s.IPCStat(ctx, out ShmidDS ds);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" :
                        $"= {IpcTestContext.Perm(ds.ShmPerm)} segsz={ds.ShmSegsz} atime={ds.ShmAtime} dtime={ds.ShmDtime} ctime={ds.ShmCtime} cpid={ds.ShmCpid} lpid={ds.ShmLpid} nattach={ds.ShmNattach}");
                    return;
                }
            case "shmset":
                {
                    ShmSeg s = sc.Hs[H(f[1])]!.S;
                    var ds = new ShmidDS { ShmPerm = new IPCPerm { UID = uint.Parse(f[2]), GID = uint.Parse(f[3]), Mode = Convert.ToUInt16(f[4], 8) } };
                    o.Add($"= {IpcTestContext.Err(s.Set(ctx, ds))}");
                    return;
                }
            case "shmrmid":
                {
                    ShmSeg s = sc.Hs[H(f[1])]!.S;
                    Errno err = s.MarkDestroyed(ctx);
                    Idle(sc);
                    o.Add($"= {IpcTestContext.Err(err)} refs={s.ReadRefs()}");
                    return;
                }
            case "shmat":
                {
                    Handle h = sc.Hs[H(f[1])]!;
                    var addr = new Addr(Convert.ToUInt64(f[2], 16));
                    Errno err = h.S.ConfigureAttach(ctx, addr, new AttachOpts(f[4] == "1", f[3] == "1", f[5] == "1"), out MMapOpts? opts);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                        return;
                    }
                    opts!.MappingIdentity!.IncRef();
                    h.Ar = new AddrRange(addr, new Addr(addr.Value + h.S.EffectiveSize()));
                    h.Writable = opts.Perms.Write;
                    err = opts.Mappable!.AddMapping(ctx, null!, h.Ar, 0, h.Writable);
                    h.Attached = true;
                    o.Add($"= len={opts.Length} off={opts.Offset} addr={IpcTestContext.Hex(opts.Addr.Value)} fixed={B(opts.Fixed)} perms={opts.Perms} max={opts.MaxPerms} same={B(ReferenceEquals(opts.Mappable, h.S))} {IpcTestContext.Err(err)} refs={h.S.ReadRefs()}");
                    return;
                }
            case "shmdt":
                {
                    Handle h = sc.Hs[H(f[1])]!;
                    h.S.RemoveMapping(ctx, null!, h.Ar, 0, h.Writable);
                    h.S.DecRef(ctx);
                    Idle(sc);
                    h.Attached = false;
                    o.Add($"= refs={h.S.ReadRefs()}");
                    return;
                }
            case "shmput":
                {
                    int j = H(f[1]);
                    sc.Hs[j]!.S.DecRef(ctx);
                    Idle(sc);
                    sc.Hs[j] = null;
                    o.Add("= ok");
                    return;
                }
            case "translate":
                {
                    ShmSeg s = sc.Hs[H(f[1])]!.S;
                    var req = new MappableRange(ulong.Parse(f[2]), ulong.Parse(f[3]));
                    var opt = new MappableRange(ulong.Parse(f[4]), ulong.Parse(f[5]));
                    Errno err = s.Translate(ctx, req, opt, AccessType.ReadOnly, out Translation[] ts, out bool bus);
                    string st = err == Errno.NOERRNO ? "ok" : bus ? $"bus={IpcTestContext.Err(err)}" : IpcTestContext.Err(err);
                    string outS = $"= {st} n={ts.Length}";
                    foreach (Translation t in ts)
                    {
                        outS += $" [{t.Source.Start},{t.Source.End})@{t.Offset}/{t.Perms}";
                    }
                    o.Add(outS);
                    return;
                }
            case "shmname":
                {
                    ShmSeg s = sc.Hs[H(f[1])]!.S;
                    o.Add($"= {s.MappedName(ctx)} dev={s.DeviceID()} ino={s.InodeID()} huge={B(s.MayUseHugepages())}");
                    return;
                }
            case "shminfo":
                {
                    ShmInfo si = sc.Reg.ShmInfo();
                    ShmParams ii = sc.Reg.IPCInfo();
                    o.Add($"= used={si.UsedIDs} tot={si.ShmTot} rss={si.ShmRss} swp={si.ShmSwp} / {ii.ShmMax} {ii.ShmMin} {ii.ShmMni} {ii.ShmSeg} {ii.ShmAll}");
                    return;
                }
            case "rmidforced":
                {
                    int old = sc.Reg.RmidForced();
                    sc.Reg.SetRmidForced(int.Parse(f[1]));
                    o.Add($"= {old}");
                    return;
                }
            case "release":
                sc.Reg.Release(ctx);
                Idle(sc);
                o.Add($"= tot={sc.Reg.ShmInfo().ShmTot}");
                return;
            case "shmfill":
                {
                    int n = 0;
                    while (true)
                    {
                        Errno err = sc.Reg.FindOrCreate(ctx, 1, Linux.IPC_PRIVATE, 4096, (FileMode)0x180, true, true, false, out _);
                        if (err != Errno.NOERRNO)
                        {
                            o.Add($"= {n} {IpcTestContext.Err(err)}");
                            return;
                        }
                        n++;
                    }
                }
            default:
                Assert.Fail($"unknown op {string.Join(' ', f)}");
                return;
        }
    }

    [Fact]
    public void FindByIDAndStatDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        MemoryFile mf = PgallocGoldenTests.NewFile(false, MemoryLocked.NewMemoryLocked());
        try
        {
            var ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] };
            ctx.Extra[PgallocCtx.CtxMemoryFile] = mf;
            ctx.Extra[ShmCtx.CtxDeviceID] = 1u;
            var reg = new ShmRegistry(ctx.Creds.UserNamespace);
            Assert.Equal(Errno.NOERRNO, reg.FindOrCreate(ctx, 1, 5, 8192, (FileMode)0x180, false, true, false, out ShmSeg? s));
            int id = s!.ID();
            bool ok = true;
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    ShmSeg? f = reg.FindByID(id);
                    ok &= f is not null && f.IPCStat(ctx, out ShmidDS ds) == Errno.NOERRNO && ds.ShmSegsz == 8192;
                    f?.DecRef(ctx);
                }
            });
            Assert.True(ok);
            Assert.Equal(0, bytes);
            s.DecRef(ctx);
        }
        finally
        {
            mf.Destroy();
        }
    }
}
