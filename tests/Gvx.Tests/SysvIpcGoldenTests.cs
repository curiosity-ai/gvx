// Replays tests/golden/sysvipc/trace.txt, written by oracle/golden_sysvipc.go
// from the real pkg/sentry/kernel/{ipc,semaphore,msgqueue,mq} code.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Mq;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Waiter;
using Xunit;
using MqAccess = Gvx.Sentry.Kernel.Mq.AccessType;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using MqQueue = Gvx.Sentry.Kernel.Mq.Queue;
using MqRegistry = Gvx.Sentry.Kernel.Mq.Registry;
using MsgQueue = Gvx.Sentry.Kernel.Msgqueue.Queue;
using MsgRegistry = Gvx.Sentry.Kernel.Msgqueue.Registry;
using SemidDS = Gvx.Abi.Amd64.SemidDS;
using SemRegistry = Gvx.Sentry.Kernel.Semaphore.Registry;
using SemSet = Gvx.Sentry.Kernel.Semaphore.Set;

namespace Gvx.Tests;

/// <summary>A task context for IPC tests whose Block fails with EINTR at once.</summary>
internal sealed class IpcTestContext : IContext
{
    public Credentials Creds = null!;
    public SyntheticClock Clock = new();
    public int Tgid;
    public bool HasTgid;
    public Dictionary<object, object?> Extra = [];

    // Boxed once, so lookups do not allocate.
    private static readonly object s_credsKey = AuthPkg.CtxCredentials;
    private static readonly object s_clockKey = KtimePkg.CtxRealtimeClock;
    private static readonly object s_tgidKey = AuthPkg.CtxThreadGroupID;

    public object? Value(object key)
    {
        if (key.Equals(s_credsKey))
        {
            return Creds;
        }
        if (key.Equals(s_clockKey))
        {
            return Clock;
        }
        if (key.Equals(s_tgidKey))
        {
            return HasTgid ? Tgid : null;
        }
        return Extra.TryGetValue(key, out object? v) ? v : null;
    }

    public void Interrupt()
    {
    }

    public bool Interrupted() => true;

    public bool Killed() => false;

    public bool BlockOn(IWaitable w, EventMask mask) => false;

    public Errno Block(Notification c) => Errno.EINTR;

    public Errno BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs)
    {
        remainingNs = timeoutNs;
        return Errno.EINTR;
    }

    public bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs)
    {
        remainingNs = timeoutNs;
        return false;
    }

    public void UninterruptibleSleepStart()
    {
    }

    public void UninterruptibleSleepFinish()
    {
    }

    /// <summary>The credentials of the IPC goldens: root, u1000, u2000, u3000, u4000, child, childroot.</summary>
    public static Credentials[] MakeCreds()
    {
        UserNamespace ns = UserNamespace.NewRootUserNamespace();
        Credentials root = Credentials.NewRootCredentials(ns);
        Assert.Equal(Errno.NOERRNO, root.NewChildUserNamespace(out UserNamespace? child));
        var ctx = new IpcTestContext { Creds = root };
        Assert.Equal(Errno.NOERRNO, child!.SetUIDMap(ctx, [new IDMapEntry(0, 1000, 10)]));
        Assert.Equal(Errno.NOERRNO, child.SetGIDMap(ctx, [new IDMapEntry(0, 1000, 10)]));
        return
        [
            root,
            Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [], null, ns),
            Credentials.NewUserCredentials(new KUID(2000), new KGID(1000), [], null, ns),
            Credentials.NewUserCredentials(new KUID(3000), new KGID(3000), [new KGID(1000)], null, ns),
            Credentials.NewUserCredentials(new KUID(4000), new KGID(4000), [], null, ns),
            Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [], null, child),
            root.ForkIntoUserNamespace(child),
        ];
    }

    public static readonly string[] CredNames = ["root", "u1000", "u2000", "u3000", "u4000", "child", "childroot"];

    public static string Err(Errno e) => e == Errno.NOERRNO ? "ok" : $"err={(int)e}";

    public static string Oct(long v) => Convert.ToString(v, 8);

    public static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    public static string Perm(in IPCPerm p) =>
        $"key={p.Key} uid={p.UID} gid={p.GID} cuid={p.CUID} cgid={p.CGID} mode={Oct(p.Mode)} seq={p.Seq}";
}

public sealed class SysvIpcGoldenTests
{
    private sealed class MqFd : FileDescriptionImpl
    {
        public override void Release(IContext ctx)
        {
        }

        public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
        {
            stat = default;
            return DentryMetadataFileDescriptionImpl.Stat();
        }

        public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
    }

    private sealed class MqFakeImpl(List<string> outp, VirtualFilesystem vfsObj) : IRegistryImpl
    {
        public readonly Dictionary<string, MqQueue> Queues = [];

        private FileDescription NewFD(IContext ctx, uint flags)
        {
            VirtualDentry vd = vfsObj.NewAnonVirtualDentry("mq");
            try
            {
                var impl = new MqFd();
                var fd = new FileDescription();
                Assert.Equal(Errno.NOERRNO, fd.Init(impl, flags, AuthPkg.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions { UseDentryMetadata = true }));
                return fd;
            }
            finally
            {
                vd.DecRef(ctx);
            }
        }

        public Errno Get(IContext ctx, string name, MqAccess access, bool block, uint flags, out FileDescription? fd, out bool exists)
        {
            outp.Add($"  get {name} {(int)access} {B(block)} {IpcTestContext.Hex(flags)}");
            fd = null;
            exists = false;
            if (name == "eacces")
            {
                return Errno.EACCES;
            }
            if (!Queues.ContainsKey(name))
            {
                return Errno.NOERRNO;
            }
            fd = NewFD(ctx, flags);
            exists = true;
            return Errno.NOERRNO;
        }

        public Errno New(IContext ctx, string name, MqQueue q, MqAccess access, bool block, FileMode perm, uint flags, out FileDescription? fd)
        {
            var sb = new StringBuilder();
            q.Generate(ctx, sb);
            outp.Add($"  new {name} {(int)access} {B(block)} {IpcTestContext.Oct((long)perm)} {IpcTestContext.Hex(flags)} {sb.ToString().TrimEnd('\n')} ready={IpcTestContext.Hex((ulong)q.Readiness(EventMask.ReadableEvents | EventMask.WritableEvents))}");
            Queues[name] = q;
            fd = NewFD(ctx, flags);
            return Errno.NOERRNO;
        }

        public Errno Unlink(IContext ctx, string name)
        {
            outp.Add($"  unlink {name}");
            return Queues.Remove(name) ? Errno.NOERRNO : Errno.ENOENT;
        }

        public void Destroy(IContext ctx) => outp.Add($"  destroy {Queues.Count}");
    }

    private static string B(bool b) => b ? "true" : "false";

    private static byte[] Text(int n, uint seed)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(((uint)i * 7) + seed);
        }
        return b;
    }

    private static ulong Fnv(byte[] b)
    {
        ulong h = 14695981039346656037;
        foreach (byte c in b)
        {
            h ^= c;
            h *= 1099511628211;
        }
        return h;
    }

    private static string SemInfoText(in SemInfo i) =>
        $"{i.SemMap} {i.SemMni} {i.SemMns} {i.SemMnu} {i.SemMsl} {i.SemOpm} {i.SemUme} {i.SemUsz} {i.SemVmx} {i.SemAem}";

    private static string MsgInfoText(in MsgInfo i) =>
        $"{i.MsgPool} {i.MsgMap} {i.MsgMax} {i.MsgMnb} {i.MsgMni} {i.MsgSsz} {i.MsgTql} {i.MsgSeg}";

    private sealed class Scenario
    {
        public Credentials[] Creds = null!;
        public IpcTestContext Ctx = null!;
        public SemRegistry Sem = null!;
        public MsgRegistry Msg = null!;
        public MqRegistry Mq = null!;
        public MqFakeImpl Impl = null!;
        public readonly List<(SemSet Set, int Num, Notification Ch)?> Waits = [];
        public SemSet? LastSet;
        public MsgQueue? LastQueue;
    }

    private static string MqName(string shown) => shown switch
    {
        "''" => "",
        _ when shown.StartsWith("n*", StringComparison.Ordinal) => new string('n', int.Parse(shown[2..])),
        _ => shown,
    };

    [Fact]
    public void Trace()
    {
        string[] lines = Golden.Lines("sysvipc", "trace.txt");
        Scenario? sc = null;
        var outp = new List<string>();
        int i = 0;
        int ops = 0;
        while (i < lines.Length)
        {
            string line = lines[i++];
            string[] f = line.Split(' ');
            outp.Clear();
            Run(ref sc, f, outp);
            foreach (string o in outp)
            {
                Assert.True(i < lines.Length, $"missing output for {line}");
                Assert.Equal(lines[i], o);
                i++;
            }
            Assert.True(i >= lines.Length || !lines[i].StartsWith("= ", StringComparison.Ordinal) && !lines[i].StartsWith("  ", StringComparison.Ordinal), $"unconsumed output after {line}: {(i < lines.Length ? lines[i] : "")}");
            ops++;
        }
        Assert.True(ops > 5000);
    }

    private static void Run(ref Scenario? scn, string[] f, List<string> o)
    {
        if (f[0] == "scenario")
        {
            var s = new Scenario { Creds = IpcTestContext.MakeCreds() };
            s.Ctx = new IpcTestContext { Creds = s.Creds[0] };
            s.Ctx.Clock.Store(KtimePkg.FromNanoseconds(long.Parse(f[2])));
            UserNamespace ns = s.Creds[0].UserNamespace;
            s.Sem = new SemRegistry(ns);
            s.Msg = new MsgRegistry(ns);
            var vfsObj = new VirtualFilesystem();
            Assert.Equal(Errno.NOERRNO, vfsObj.Init(s.Ctx));
            s.Impl = new MqFakeImpl(o, vfsObj);
            s.Mq = new MqRegistry(ns, s.Impl);
            scn = s;
            return;
        }
        Scenario sc = scn!;
        IpcTestContext ctx = sc.Ctx;
        // The impl writes into the list passed at scenario start.
        Credentials c = ctx.Creds;
        switch (f[0])
        {
            case "as":
                ctx.Creds = sc.Creds[Array.IndexOf(IpcTestContext.CredNames, f[1])];
                return;
            case "tick":
                ctx.Clock.Add(long.Parse(f[1]));
                return;
            case "semget":
                {
                    Errno err = sc.Sem.FindOrCreate(ctx, int.Parse(f[1]), int.Parse(f[2]), (FileMode)Convert.ToUInt32(f[3], 8), f[4] == "1", f[5] == "1", f[6] == "1", out SemSet? set);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" : $"= id={set!.ID()} size={set.Size()}");
                    sc.LastSet = set ?? sc.LastSet;
                    return;
                }
            case "semrm":
                o.Add($"= {IpcTestContext.Err(sc.Sem.Remove(int.Parse(f[1]), c))}");
                return;
            case "semstat":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    Errno err = f[2] == "1" ? set.GetStatAny(c, out SemidDS ds) : set.GetStat(c, out ds);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" : $"= {IpcTestContext.Perm(ds.SemPerm)} otime={ds.SemOTime} ctime={ds.SemCTime} nsems={ds.SemNSems}");
                    return;
                }
            case "semset":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    var ds = new SemidDS { SemPerm = new IPCPerm { UID = uint.Parse(f[2]), GID = uint.Parse(f[3]), Mode = Convert.ToUInt16(f[4], 8) } };
                    o.Add($"= {IpcTestContext.Err(set.Set_(ctx, ds))}");
                    return;
                }
            case "setval":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    o.Add($"= {IpcTestContext.Err(set.SetVal(ctx, int.Parse(f[2]), short.Parse(f[3]), c, int.Parse(f[4])))}");
                    return;
                }
            case "getval":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    Errno err = set.GetVal(int.Parse(f[2]), c, out short v);
                    o.Add($"= {v} {IpcTestContext.Err(err)}");
                    return;
                }
            case "getall":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    Errno err = set.GetValAll(c, out ushort[]? vals);
                    IEnumerable<ushort> shown = (vals ?? []).Take(8);
                    o.Add($"= [{string.Join(' ', shown)}] {IpcTestContext.Err(err)}");
                    return;
                }
            case "setall":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    string[] parts = f[3].Split(',');
                    var vals = new ushort[set.Size()];
                    for (int j = 0; j < vals.Length; j++)
                    {
                        vals[j] = vals.Length > 8 ? (ushort)(j % 3) : ushort.Parse(parts[j + 1]);
                    }
                    o.Add($"= {IpcTestContext.Err(set.SetValAll(ctx, vals, c, int.Parse(f[2])))}");
                    return;
                }
            case "semcount":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    int num = int.Parse(f[2]);
                    long v;
                    Errno err;
                    switch (f[3])
                    {
                        case "0":
                            err = set.GetPID(num, c, out int pid);
                            v = pid;
                            break;
                        case "1":
                            err = set.CountNegativeWaiters(num, c, out ushort n1);
                            v = n1;
                            break;
                        default:
                            err = set.CountZeroWaiters(num, c, out ushort n2);
                            v = n2;
                            break;
                    }
                    o.Add($"= {v} {IpcTestContext.Err(err)}");
                    return;
                }
            case "semop":
                {
                    SemSet? set = sc.Sem.FindByID(int.Parse(f[1]));
                    var opsList = new List<Sembuf>();
                    foreach (string p in f[3].Split(','))
                    {
                        string[] q = p.Split(':');
                        opsList.Add(new Sembuf { SemNum = ushort.Parse(q[0]), SemOp = short.Parse(q[1]), SemFlg = short.Parse(q[2]) });
                    }
                    if (set is null)
                    {
                        o.Add("= nil");
                        return;
                    }
                    Errno err = set.ExecuteOps(ctx, opsList.ToArray(), c, int.Parse(f[2]), out Notification? ch, out int num);
                    if (ch is not null)
                    {
                        sc.Waits.Add((set, num, ch));
                        o.Add($"= wait {num} w{sc.Waits.Count - 1}");
                    }
                    else
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                    }
                    return;
                }
            case "waiters":
                {
                    var parts = new List<string>();
                    for (int j = 0; j < sc.Waits.Count; j++)
                    {
                        if (sc.Waits[j] is not { } w)
                        {
                            continue;
                        }
                        if (w.Ch.TryReceive())
                        {
                            parts.Add($"w{j}:woken");
                            sc.Waits[j] = null;
                        }
                        else
                        {
                            parts.Add($"w{j}:wait");
                        }
                    }
                    o.Add($"= {string.Join(' ', parts)}");
                    return;
                }
            case "abort":
                {
                    int j = int.Parse(f[1][1..]);
                    var w = sc.Waits[j]!.Value;
                    w.Set.AbortWait(w.Num, w.Ch);
                    sc.Waits[j] = null;
                    o.Add("= ok");
                    return;
                }
            case "seminfo":
                o.Add($"= {SemInfoText(sc.Sem.SemInfo())} / {SemInfoText(sc.Sem.IPCInfo())} highest={sc.Sem.HighestIndex()}");
                return;
            case "semindex":
                {
                    SemSet? set = sc.Sem.FindByIndex(int.Parse(f[1]));
                    o.Add(set is null ? "= nil" : $"= id={set.ID()}");
                    return;
                }
            case "msgget":
                {
                    Errno err = sc.Msg.FindOrCreate(ctx, int.Parse(f[1]), (FileMode)Convert.ToUInt32(f[2], 8), f[3] == "1", f[4] == "1", f[5] == "1", out MsgQueue? q);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" : $"= id={q!.ID()}");
                    sc.LastQueue = q ?? sc.LastQueue;
                    return;
                }
            case "msgrm":
                o.Add($"= {IpcTestContext.Err(sc.Msg.Remove(int.Parse(f[1]), c))}");
                return;
            case "msgsnd":
                {
                    Errno err = sc.Msg.FindByID(int.Parse(f[1]), out MsgQueue? q);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                        return;
                    }
                    var m = new Gvx.Sentry.Kernel.Msgqueue.Message(long.Parse(f[2]), Text(int.Parse(f[3]), uint.Parse(f[4])));
                    o.Add($"= {IpcTestContext.Err(q!.Send(ctx, m, f[5] == "1", int.Parse(f[6])))}");
                    return;
                }
            case "msgrcv":
                {
                    Errno err = sc.Msg.FindByID(int.Parse(f[1]), out MsgQueue? q);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                        return;
                    }
                    int flags = Convert.ToInt32(f[4], 16);
                    err = q!.Receive(ctx, long.Parse(f[2]), ulong.Parse(f[3]), flags, int.Parse(f[5]), out var msg);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" : $"= type={msg!.Type} len={msg.Text.Length} fnv={Fnv(msg.Text):x}");
                    return;
                }
            case "msgctl":
                {
                    Errno err = sc.Msg.FindByID(int.Parse(f[1]), out MsgQueue? q);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                        return;
                    }
                    if (f[2] is "0" or "1")
                    {
                        err = f[2] == "0" ? q!.Stat(ctx, out MsqidDS ds) : q!.StatAny(ctx, out ds);
                        o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" :
                            $"= {IpcTestContext.Perm(ds.MsgPerm)} stime={ds.MsgStime} rtime={ds.MsgRtime} ctime={ds.MsgCtime} cbytes={ds.MsgCbytes} qnum={ds.MsgQnum} qbytes={ds.MsgQbytes} lspid={ds.MsgLspid} lrpid={ds.MsgLrpid}");
                    }
                    else
                    {
                        var ds = new MsqidDS { MsgPerm = new IPCPerm { UID = uint.Parse(f[3]), GID = uint.Parse(f[4]), Mode = Convert.ToUInt16(f[5], 8) }, MsgQbytes = ulong.Parse(f[6]) };
                        o.Add($"= {IpcTestContext.Err(q!.Set(ctx, ds))}");
                    }
                    return;
                }
            case "msginfo":
                o.Add($"= {MsgInfoText(sc.Msg.MsgInfo(ctx))} / {MsgInfoText(sc.Msg.IPCInfo(ctx))}");
                return;
            case "mqopen":
                {
                    string name = MqName(f[1]);
                    MqAttr? attr = null;
                    if (f[7] != "nil")
                    {
                        string[] a = f[7].Split(':');
                        attr = new MqAttr { MqMaxmsg = long.Parse(a[0]), MqMsgsize = long.Parse(a[1]) };
                    }
                    var opts = new OpenOpts { Name = name, Access = (MqAccess)int.Parse(f[2]), Create = f[3] == "true", Exclusive = f[4] == "true", Block = f[5] == "true" };
                    Errno err = sc.Mq.FindOrCreate(ctx, opts, (FileMode)Convert.ToUInt32(f[6], 8), attr, out FileDescription? fd);
                    if (err != Errno.NOERRNO)
                    {
                        o.Add($"= {IpcTestContext.Err(err)}");
                    }
                    else
                    {
                        o.Add($"= flags={IpcTestContext.Hex(VtState.Amd64OpenFlags(fd!.StatusFlags()))}");
                        fd.DecRef(ctx);
                    }
                    return;
                }
            case "mqunlink":
                o.Add($"= {IpcTestContext.Err(sc.Mq.Remove(ctx, MqName(f[1])))}");
                return;
            case "mqview":
                {
                    MqQueue q = sc.Impl.Queues[MqName(f[1])];
                    Errno err = Views.NewView(q, (MqAccess)int.Parse(f[2]), false, out IView? v);
                    o.Add(err != Errno.NOERRNO ? $"= {IpcTestContext.Err(err)}" : $"= mq.{v!.GetType().Name} ready={IpcTestContext.Hex((ulong)v.Readiness((EventMask)0xffff))}");
                    return;
                }
            case "mqflush":
                {
                    MqQueue q = sc.Impl.Queues[MqName(f[1])];
                    int tg = int.Parse(f[2]);
                    ctx.Tgid = tg;
                    ctx.HasTgid = tg != 0;
                    q.Flush(ctx);
                    var sb = new StringBuilder();
                    q.Generate(ctx, sb);
                    o.Add($"= {sb.ToString().TrimEnd('\n')}");
                    ctx.HasTgid = false;
                    return;
                }
            case "woken":
                o.Add($"= {B(sc.Waits[0]!.Value.Ch.TryReceive())}");
                return;
            case "semopstale":
                {
                    string[] q = f[1].Split(':');
                    Sembuf[] sops = [new Sembuf { SemNum = ushort.Parse(q[0]), SemOp = short.Parse(q[1]), SemFlg = short.Parse(q[2]) }];
                    o.Add($"= {IpcTestContext.Err(sc.LastSet!.ExecuteOps(ctx, sops, c, 7, out _, out _))}");
                    return;
                }
            case "msgsndstale":
                o.Add($"= {IpcTestContext.Err(sc.LastQueue!.Send(ctx, new Gvx.Sentry.Kernel.Msgqueue.Message(1, "x"u8.ToArray()), true, 7))}");
                return;
            case "msgrcvstale":
                o.Add($"= {IpcTestContext.Err(sc.LastQueue!.Receive(ctx, 0, 100, 0, 7, out _))}");
                return;
            case "semfill" or "msgfill":
                {
                    int n = 0;
                    while (true)
                    {
                        Errno err = f[0] == "semfill"
                            ? sc.Sem.FindOrCreate(ctx, 0, 1, (FileMode)0x180, true, true, false, out _)
                            : sc.Msg.FindOrCreate(ctx, 0, (FileMode)0x180, true, true, false, out _);
                        if (err != Errno.NOERRNO)
                        {
                            o.Add($"= {n} {IpcTestContext.Err(err)}");
                            return;
                        }
                        n++;
                    }
                }
            case "mqdestroy":
                sc.Mq.Destroy(ctx);
                o.Add("= ok");
                return;
            default:
                Assert.Fail($"unknown op {string.Join(' ', f)}");
                return;
        }
    }

    [Fact]
    public void SemopDoesNotAllocate()
    {
        var ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] };
        var reg = new SemRegistry(ctx.Creds.UserNamespace);
        Assert.Equal(Errno.NOERRNO, reg.FindOrCreate(ctx, 0, 4, (FileMode)0x180, true, true, false, out SemSet? set));
        Sembuf[] inc = [new Sembuf { SemNum = 0, SemOp = 1 }, new Sembuf { SemNum = 1, SemOp = 1 }];
        Sembuf[] dec = [new Sembuf { SemNum = 0, SemOp = -1 }, new Sembuf { SemNum = 1, SemOp = -1 }];
        Credentials c = ctx.Creds;
        bool ok = true;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                ok &= set!.ExecuteOps(ctx, inc, c, 1, out _, out _) == Errno.NOERRNO;
                ok &= set.ExecuteOps(ctx, dec, c, 1, out _, out _) == Errno.NOERRNO;
                ok &= set.GetVal(0, c, out short v) == Errno.NOERRNO && v == 0;
            }
        });
        Assert.True(ok);
        Assert.Equal(0, bytes);
    }
}
