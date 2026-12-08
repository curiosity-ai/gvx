// Differential tests for pkg/sentry/fsimpl/mqfs (oracle/golden_mqfs.go).
// MqState mirrors mqState.run in the oracle and falls back to SfState.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Mqfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Mq;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using IpcContextID = Gvx.Sentry.Kernel.Ipc.ContextID;
using FileMode = Gvx.Abi.FileMode;
using MqFilesystemType = Gvx.Sentry.Fsimpl.Mqfs.FilesystemType;
using MqAccess = Gvx.Sentry.Kernel.Mq.AccessType;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/golden_mqfs.go (Go mqState).</summary>
internal sealed class MqState
{
    private sealed class IpcNs : IIpcNamespace
    {
        public Registry? Reg;
        public int Decs;

        public Registry? PosixQueues() => Reg;

        public void DecRef(IContext ctx) => Decs++;
    }

    private sealed class MqCtx(IContext parent, MqState m) : ContextWrapper(parent)
    {
        private static readonly object s_ipc = IpcContextID.CtxIPCNamespace;
        private static readonly object s_tgid = Auth.CtxThreadGroupID;

        public override object? Value(object key)
        {
            if (Equals(key, s_ipc))
            {
                return m._ns;
            }
            if (Equals(key, s_tgid))
            {
                return m._tgid;
            }
            return Parent.Value(key);
        }
    }

    private SfState _sf = null!;
    private IpcNs? _ns;
    private int _tgid;

    /// <summary>The file description a script named name.</summary>
    public FileDescription Fd(string name) => _sf.Vt._fds[name];

    /// <summary>The context of the scripts.</summary>
    public IContext Ctx => _sf.Vt.Ctx;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => VtState.Err(e);

    private static MqAccess Access(string s) => s switch
    {
        "r" => MqAccess.ReadOnly,
        "w" => MqAccess.WriteOnly,
        "rw" => MqAccess.ReadWrite,
        _ => (MqAccess)VtState.Int(s),
    };

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newmq")
        {
            _sf = new SfState();
            _sf.Run("newsf");
            _sf.Vt.Ctx = new MqCtx(_sf.Vt.Ctx, this);
            _ns = new IpcNs();
            _tgid = 1;
            return "ok";
        }
        VtState st = _sf.Vt;
        IContext ctx = st.Ctx;
        Errno err;
        switch (f[0])
        {
            case "mqinit":
            {
                st.VfsObj.MustRegisterFilesystemType(Mqfs.Name, new MqFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                err = RegistryImpl.NewRegistryImpl(ctx, st.VfsObj, st.Creds, out RegistryImpl? impl);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _ns!.Reg = new Registry(st.Creds.UserNamespace, impl!);
                return "ok";
            }
            case "mqnons":
                _ns = null;
                return "ok";
            case "mqnoreg":
                _ns = new IpcNs();
                return "ok";
            case "mqns":
                return Inv($"ok decs={_ns!.Decs}");
            case "mqtgid":
                _tgid = (int)VtState.Int(f[1]);
                return "ok";
            case "mqopen":
            {
                var opts = new OpenOpts
                {
                    Name = VtState.PathArg(f[2]),
                    Access = Access(f[3]),
                    Create = f[4] == "1",
                    Exclusive = f[5] == "1",
                    Block = f[6] == "1",
                };
                MqAttr? attr = null;
                if (f.Length > 9)
                {
                    attr = new MqAttr { MqMaxmsg = VtState.Int(f[8]), MqMsgsize = VtState.Int(f[9]) };
                }
                err = _ns!.Reg!.FindOrCreate(ctx, opts, new FileMode((ushort)Convert.ToUInt32(f[7], 8)), attr, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = nfd!;
                return $"ok flags={VtState.Amd64OpenFlags(nfd!.StatusFlags()).ToString("x", CultureInfo.InvariantCulture)} r={B(nfd.IsReadable())} w={B(nfd.IsWritable())} {st.VdString(nfd.VirtualDentry())}";
            }
            case "mqunlink":
                return Err(_ns!.Reg!.Remove(ctx, VtState.PathArg(f[1])));
            case "mqdestroy":
                _ns!.Reg!.Destroy(ctx);
                return "ok";
            case "mqlong":
            {
                string name = new('q', (int)VtState.Int(f[1]));
                if (f[2] == "unlink")
                {
                    return Err(_ns!.Reg!.Remove(ctx, name));
                }
                err = _ns!.Reg!.FindOrCreate(ctx, new OpenOpts { Name = name, Access = MqAccess.ReadWrite, Create = true }, new FileMode(0x1A4), null, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                nfd!.DecRef(ctx);
                return "ok";
            }
            case "mqstat":
            {
                var pop = st.Pop(VtState.Bytes(f[1]), true, default);
                err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_ALL }, out Statx s);
                return err != Errno.NOERRNO ? Err(err) : "ok " + PfState.StatString(s);
            }
            case "mqfstat":
            {
                err = st._fds[f[1]].Stat(ctx, new StatOptions { Mask = Linux.STATX_ALL }, out Statx s);
                return err != Errno.NOERRNO ? Err(err) : "ok " + PfState.StatString(s);
            }
            case "mqfsetstat":
                return Err(st._fds[f[1]].SetStat(ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)Convert.ToUInt32(f[2], 8) } }));
            case "mqfdinfo":
            {
                FileDescription fd = st._fds[f[1]];
                return $"ok epollable={B(fd.Epollable())} locks={B(fd.SupportsLocks())}";
            }
        }
        try
        {
            return _sf.Run(line);
        }
        catch (VfsException e)
        {
            // Go returns fmt.Errorf errors, which vtErr prints as text.
            return "error: " + e.Message;
        }
    }
}

/// <summary>Replays the mqfs golden scripts.</summary>
public class MqfsGoldenTests
{
    [Fact]
    public void MqfsMatchesGo()
    {
        var mismatches = new List<string>();
        MqState? m = null;
        foreach (string line in Golden.Lines("mqfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            if (cmd == "newmq")
            {
                m = new MqState();
            }
            string got = m!.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
    }

    /// <summary>Reading a queue's status line regenerates it without allocating.</summary>
    [Fact]
    public void ReadStatusDoesNotAllocate()
    {
        var m = new MqState();
        m.Run("newmq");
        m.Run("mqinit");
        Assert.StartsWith("ok", m.Run("mqopen a q rw 1 0 0 0644"), StringComparison.Ordinal);
        FileDescription fd = m.Fd("a");
        IContext ctx = m.Ctx;
        IOSequence dst = IOSequence.OfBytes(new byte[128]);
        for (int i = 0; i < 4; i++)
        {
            fd.PRead(ctx, dst, 0, default, out _);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        long total = 0;
        for (int i = 0; i < 100; i++)
        {
            fd.PRead(ctx, dst, 0, default, out long n);
            total += n;
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(6000, total);
        Assert.Equal(0, allocated);
    }
}
