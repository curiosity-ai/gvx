// Replays tests/golden/controlckpt/ckpt.txt
// (oracle/controlckptgolden/controlckpt_golden_test.go): the checkpoint hooks
// of pkg/sentry/control on the kernel fixture. The external networking
// toggles, the save/restore exec binary, cuda-checkpoint with its filters,
// toggles, and undo, and the TPU hooks over pipes. Exec'd processes run
// /init on the fake platform; the driver answers them by argv.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Google.Protobuf;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Devices;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Sentry.Devices.Tpuproxy.Vfio;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;
using SentryStateSaveOpts = Gvx.Sentry.State.SaveOpts;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using TpuPb = Gvx.Sentry.Control.Proto;

namespace Gvx.Tests;

/// <summary>The scripted host of the controlckpt golden: opens give eventfds; nothing else may reach the host.</summary>
internal sealed class CkptFakeHost : IDeviceProxyHost
{
    private readonly Dictionary<int, string> _names = [];
    public readonly List<string> Log = [];

    public long Ioctl(int fd, ulong cmd, ulong arg) => throw new InvalidOperationException($"unexpected host ioctl {cmd:x}");

    public int Openat(string path, int flags)
    {
        int fd = Posix.Eventfd(0, Linux.EFD_CLOEXEC | Linux.EFD_NONBLOCK);
        if (fd < 0)
        {
            throw new InvalidOperationException("eventfd failed");
        }
        lock (Log)
        {
            _names[fd] = Path.GetFileName(path);
            Log.Add($"open {path} flags=0x{flags:x}");
        }
        return fd;
    }

    public int Close(int fd)
    {
        lock (Log)
        {
            Log.Add("close " + _names.GetValueOrDefault(fd, ""));
            _names.Remove(fd);
        }
        return Posix.Close(fd);
    }

    public long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset) => throw new InvalidOperationException("unexpected mmap");

    public long Munmap(ulong addr, ulong length) => throw new InvalidOperationException("unexpected munmap");

    public long Mremap(ulong oldAddr, ulong oldSize, ulong newSize, int flags, ulong newAddr) => throw new InvalidOperationException("unexpected mremap");

    public long Madvise(ulong addr, ulong length, int advice) => throw new InvalidOperationException("unexpected madvise");

    public long Pread(int fd, ulong buf, ulong count, long offset) => throw new InvalidOperationException("unexpected pread");

    public long Pwrite(int fd, ulong buf, ulong count, long offset) => throw new InvalidOperationException("unexpected pwrite");

    public int Eventfd(uint initval, int flags) => throw new InvalidOperationException("unexpected eventfd");
}

/// <summary>Drives the hooks (Go ckptState).</summary>
internal sealed class ControlCkptDriver(KernelTestFixture f, CkptFakeHost host)
{
    private readonly HashSet<ThreadGroupT> _known = new(ReferenceEqualityComparer.Instance);

    private List<string> Out => f.Out;

    private IContext Sctx => f.K.SupervisorContext();

    private static string Err(Exception? e) => e is null ? "ok" : GoText.Quote(e.Message);

    public void HostLines()
    {
        lock (host.Log)
        {
            foreach (string l in host.Log)
            {
                Out.Add("  h " + l);
            }
            host.Log.Clear();
        }
    }

    public void Mknod(string path, uint major, uint minor)
    {
        var root = f.Task(1).FSContext().RootDirectory();
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(path)) };
            Errno err = f.K.VFS().MknodAt(Sctx, f._creds, ref pop, new MknodOptions
            {
                Mode = new Gvx.Abi.FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)),
                DevMajor = major,
                DevMinor = minor,
            });
            Assert.Equal(Errno.NOERRNO, err);
        }
        finally
        {
            root.DecRef(Sctx);
        }
    }

    public void Open(int tid, string path, int fd)
    {
        f.Run(tid, t =>
        {
            var root = t.FSContext().RootDirectory();
            try
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(path)) };
                var opts = new OpenOptions { Flags = Linux.O_RDWR };
                Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out FileDescription? file);
                Assert.Equal(Errno.NOERRNO, err);
                f.SetName(file!, path[1..]);
                Assert.Equal(Errno.NOERRNO, t.FDTable()!.NewFDAt(t, fd, file!, default, out FileDescription? old));
                old?.DecRef(t);
                file!.DecRef(t);
            }
            finally
            {
                root.DecRef(t);
            }
        });
        Out.Add($"= open {tid} {path} fd={fd}");
        HostLines();
    }

    public void Pipe(int tid, int r, int w)
    {
        f.Run(tid, t =>
        {
            Assert.Equal(Errno.NOERRNO, Pipefs.NewConnectedPipeFDs(t, t.Kernel().PipeMount()!, 0, out FileDescription? rfd, out FileDescription? wfd));
            f.SetName(rfd!, $"pipe{r}.r");
            f.SetName(wfd!, $"pipe{r}.w");
            Assert.Equal(Errno.NOERRNO, t.FDTable()!.NewFDAt(t, r, rfd!, default, out FileDescription? o1));
            o1?.DecRef(t);
            Assert.Equal(Errno.NOERRNO, t.FDTable()!.NewFDAt(t, w, wfd!, default, out FileDescription? o2));
            o2?.DecRef(t);
            wfd!.DecRef(t);
            rfd!.DecRef(t);
        });
        Out.Add($"= pipe {tid} {r} {w}");
    }

    public void SetName(int tid, string name)
    {
        f.Run(tid, t => t.SetName(name));
        Out.Add($"= name {tid} {name}");
    }

    public void Locks()
    {
        var root = f.K.RootPIDNamespace();
        var l = new List<string>();
        foreach (ThreadGroupT tg in root.ThreadGroups())
        {
            if (tg.Leader() is null)
            {
                continue;
            }
            int n = tg.SigsegvLockCount.Load();
            if (n != 0)
            {
                l.Add($"{root.IDOfThreadGroup(tg).Value}:{n}");
            }
        }
        l.Sort(StringComparer.Ordinal);
        Out.Add($"= locks [{string.Join(' ', l)}]");
    }

    private void Snapshot()
    {
        foreach (ThreadGroupT tg in f.K.RootPIDNamespace().ThreadGroups())
        {
            _known.Add(tg);
        }
    }

    // Waits for a thread group the hooks exec'd, idle on the platform.
    private ThreadGroupT Next()
    {
        long deadline = Environment.TickCount64 + 20_000;
        while (true)
        {
            foreach (ThreadGroupT tg in f.K.RootPIDNamespace().ThreadGroups())
            {
                if (_known.Contains(tg) || tg.Leader() is not { } l || f.Plat.Ctx(l) is null)
                {
                    continue;
                }
                f.Quiesce();
                _known.Add(tg);
                return tg;
            }
            if (Environment.TickCount64 > deadline)
            {
                throw new InvalidOperationException("no exec'd process appeared");
            }
            Thread.Sleep(1);
        }
    }

    private byte[] MmBytes(KTask t, Addr start, Addr end)
    {
        byte[] b = new byte[(int)(end.Value - start.Value)];
        Assert.Equal(Errno.NOERRNO, t.MemoryManager()!.CopyIn(Sctx, start, b, new IOOpts(true), out _));
        return b;
    }

    private string[] Argv(KTask t)
    {
        var mm = t.MemoryManager()!;
        string s = Encoding.Latin1.GetString(MmBytes(t, mm.ArgvStart(), mm.ArgvEnd()));
        if (s.EndsWith('\0'))
        {
            s = s[..^1];
        }
        return s.Split('\0');
    }

    private string Answer(ThreadGroupT tg, string output, int status)
    {
        KTask t = tg.Leader()!;
        int tid = f.K.RootPIDNamespace().IDOfTask(t).Value;
        var mm = t.MemoryManager()!;
        string[] argv = Argv(t);
        byte[] envv = MmBytes(t, mm.EnvvStart(), mm.EnvvEnd());
        var fds = new List<string>();
        t.FDTable()!.ForEach(Sctx, (fd, file, _) =>
        {
            fds.Add(fd.ToString(CultureInfo.InvariantCulture) + (file.IsReadable() ? "r" : "") + (file.IsWritable() ? "w" : ""));
            return true;
        });
        if (output != "")
        {
            FileDescription file = t.GetFile(1)!;
            Assert.Equal(Errno.NOERRNO, file.Write(Sctx, IOSequence.OfBytes(Encoding.Latin1.GetBytes(output)), default, out _));
            file.DecRef(Sctx);
            // Wait until the collector has read the output.
            var addr = f.MMap(tid);
            while (true)
            {
                uint n = 0;
                f.Run(tid, t2 =>
                {
                    FileDescription file2 = t2.GetFile(1)!;
                    try
                    {
                        var args = new SyscallArguments();
                        args[0] = new Gvx.Sentry.Arch.SyscallArgument(1);
                        args[1] = new Gvx.Sentry.Arch.SyscallArgument(Linux.FIONREAD);
                        args[2] = new Gvx.Sentry.Arch.SyscallArgument(addr.Value);
                        Assert.Equal(Errno.NOERRNO, file2.Ioctl(t2, t2.MemoryManager()!, 16, in args, out _));
                        byte[] b = new byte[4];
                        Assert.Equal(Errno.NOERRNO, t2.CopyInBytes(addr, b, out _));
                        n = BinaryPrimitives.ReadUInt32LittleEndian(b);
                    }
                    finally
                    {
                        file2.DecRef(t2);
                    }
                });
                if (n == 0)
                {
                    break;
                }
                Thread.Sleep(1);
            }
            Thread.Sleep(20);
        }
        f.Syscall(tid, 231, (ulong)status);
        return $"exec argv=[{string.Join(' ', argv.Select(a => GoText.Quote(a)))}] envv={GoText.Quote(envv)} fds=[{string.Join(' ', fds)}] out={GoText.Quote(output)} status={status}";
    }

    /// <summary>Runs fn on its own thread, serves n exec'd processes from answers, and prints them sorted and fn's error (Go call).</summary>
    public void Call(string name, int n, Dictionary<string, (string Out, int Status)>? answers, Action fn)
    {
        Out.Add("> " + name);
        Snapshot();
        Exception? err = null;
        var th = new Thread(() =>
        {
            try
            {
                fn();
            }
            catch (Exception e)
            {
                err = e;
            }
        })
        {
            IsBackground = true,
        };
        th.Start();
        var lines = new List<string>();
        for (int i = 0; i < n; i++)
        {
            ThreadGroupT tg = Next();
            string argv = string.Join(' ', Argv(tg.Leader()!));
            Assert.True(answers!.TryGetValue(argv, out var a), $"no answer for {argv}");
            lines.Add(Answer(tg, a.Out, a.Status));
        }
        Assert.True(th.Join(TimeSpan.FromSeconds(60)), $"{name} did not return");
        f.Quiesce();
        lines.Sort(StringComparer.Ordinal);
        foreach (string l in lines)
        {
            Out.Add("  " + l);
        }
        Out.Add("= " + Err(err));
        HostLines();
    }

    private byte[] ReadPipe(int tid, int fd, int n)
    {
        FileDescription file = f.Task(tid).GetFile(fd)!;
        try
        {
            byte[] buf = new byte[n];
            int got = 0;
            long deadline = Environment.TickCount64 + 20_000;
            while (got < n)
            {
                Errno err = file.Read(Sctx, IOSequence.OfBytes(buf).DropFirst(got), default, out long r);
                got += (int)r;
                Assert.True(err == Errno.NOERRNO || err == Errno.EWOULDBLOCK, $"Read: {err}");
                if (got < n)
                {
                    Assert.True(Environment.TickCount64 < deadline, $"no request on fd {fd}");
                    Thread.Sleep(1);
                }
            }
            return buf;
        }
        finally
        {
            file.DecRef(Sctx);
        }
    }

    /// <summary>Runs fn, answers one TPU request on the pipes of tid with resp, and prints both and fn's error (Go tpuCall).</summary>
    public void TpuCall(string name, int tid, TpuPb.ControlResponse? resp, Action fn)
    {
        Out.Add("> " + name);
        Exception? err = null;
        var th = new Thread(() =>
        {
            try
            {
                fn();
            }
            catch (Exception e)
            {
                err = e;
            }
        })
        {
            IsBackground = true,
        };
        th.Start();
        if (resp is not null)
        {
            byte[] size = ReadPipe(tid, 10, 4);
            byte[] req = ReadPipe(tid, 10, (int)BinaryPrimitives.ReadUInt32BigEndian(size));
            Out.Add($"  req {Convert.ToHexStringLower(size)}{Convert.ToHexStringLower(req)}");
            byte[] b = resp.ToByteArray();
            byte[] msg = new byte[4 + b.Length];
            BinaryPrimitives.WriteUInt32BigEndian(msg, (uint)b.Length);
            b.CopyTo(msg, 4);
            Out.Add($"  rsp {Convert.ToHexStringLower(msg)}");
            FileDescription file = f.Task(tid).GetFile(13)!;
            Assert.Equal(Errno.NOERRNO, file.Write(Sctx, IOSequence.OfBytes(msg), default, out _));
            file.DecRef(Sctx);
        }
        Assert.True(th.Join(TimeSpan.FromSeconds(60)), $"{name} did not return");
        Out.Add("= " + Err(err));
        HostLines();
    }

    /// <summary>Prints the NICs of the root stack (Go nics).</summary>
    public void Nics()
    {
        var st = ((Gvx.Sentry.Socket.Netstack.Stack)f.K.RootNetworkNamespace()!.Stack()!).TcpipStack;
        var info = st.NICInfo();
        foreach (var id in info.Keys.OrderBy(k => (int)k))
        {
            var fl = info[id].Flags;
            Out.Add($"  nic {(int)id} {info[id].Name} up={(fl.Up ? "true" : "false")} running={(fl.Running ? "true" : "false")}");
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class ControlCkptGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && Environment.SystemPageSize == 4096;

    private static Exception? Try(Action a)
    {
        try
        {
            a();
            return null;
        }
        catch (InvalidOperationException e)
        {
            return e;
        }
    }

    private static string Err(Exception? e) => e is null ? "ok" : GoText.Quote(e.Message);

    private static string TcpipErr(Gvx.Tcpip.Error? e) => e is null ? "ok" : GoText.Quote(e.ToString()!);

    [Fact]
    public void HooksMatchGo()
    {
        if (!Supported())
        {
            return;
        }
        IDeviceProxyHost old = DeviceProxyHost.Current;
        var host = new CkptFakeHost();
        DeviceProxyHost.Current = host;
        var f = new KernelTestFixture();
        f.Init(new KernelTestOptions { NetNS = userNS => SockTestFixture.NewNetNS(userNS, out _, out _) });
        var d = new ControlCkptDriver(f, host);
        KernelT k = f.K;
        try
        {
            var life = new Lifecycle { Kernel = k };
            var o = f.Out;

            // External networking.
            o.Add("> nics");
            d.Nics();
            var st = ((Gvx.Sentry.Socket.Netstack.Stack)k.RootNetworkNamespace()!.Stack()!).TcpipStack;
            foreach (var (name, fn) in new (string, Func<string>)[]
            {
                ("pause", () => Err(Try(() => life.PauseExternalNetworking(null, null)))),
                ("enable 2", () => TcpipErr(st.EnableNIC((Gvx.Tcpip.NICID)2))),
                ("disable 2", () => TcpipErr(st.DisableNIC((Gvx.Tcpip.NICID)2))),
                ("resume", () => Err(Try(() => life.ResumeExternalNetworking(null, null)))),
                ("enable 2", () => TcpipErr(st.EnableNIC((Gvx.Tcpip.NICID)2))),
                ("pause", () => Err(Try(() => life.PauseExternalNetworking(null, null)))),
                ("disable 1", () => TcpipErr(st.DisableNIC((Gvx.Tcpip.NICID)1))),
                ("enable 1", () => TcpipErr(st.EnableNIC((Gvx.Tcpip.NICID)1))),
                ("resume", () => Err(Try(() => life.ResumeExternalNetworking(null, null)))),
                ("enable 9", () => TcpipErr(st.EnableNIC((Gvx.Tcpip.NICID)9))),
            })
            {
                o.Add($"> {name} {fn()}");
                d.Nics();
            }

            NvproxyPkg.Init();
            NvproxyPkg.Register(k.VFS(), new Options
            {
                DriverVersion = NvproxyPkg.LatestDriver(),
                DriverCaps = DriverCaps.CapCompute | DriverCaps.CapUtility,
                HostSettings = new HostSettings(),
            });
            Vfio.Register(k.VFS(), false);
            d.Mknod("/nvidiactl", NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE);
            d.Mknod("/vfio", Linux.MISC_MAJOR, Vfio.VFIO_MINOR);
            foreach (string op in new[] { "fork 1", "clone 2 0x50f00 1", "fork 1", "fork 1", "fork 1", "clone 6 0x50f00 1", "clone 6 0x50f00 1" })
            {
                f.Op(op);
            }
            d.Open(2, "/nvidiactl", 5);
            d.Open(4, "/nvidiactl", 5);
            d.Open(6, "/vfio", 5);
            d.Pipe(6, 10, 11);
            d.Pipe(6, 12, 13);
            d.SetName(3, "cuda0123456789a");
            d.Locks();

            // The save/restore binary.
            o.Add($"> configure nope {Err(Try(() => StateControl.ConfigureSaveRestoreExec(k, ["/init", "x"], 10_000_000_000, "nope")))}");
            o.Add($"> configure {Err(Try(() => StateControl.ConfigureSaveRestoreExec(k, ["/init", "x"], 10_000_000_000, "")))}");
            d.Call("saverestore save", 1, new() { ["/init x"] = ("saved\n", 0) }, () => StateControl.SaveRestoreExec(k, SaveRestoreExecMode.Save));
            d.Call("saverestore resume", 1, new() { ["/init x"] = ("", 3) }, () => StateControl.SaveRestoreExec(k, SaveRestoreExecMode.Resume));
            d.Call("presave exec", 1, new() { ["/init y z"] = ("", 1) }, () => StateControl.PreSave(k, new SentryStateSaveOpts(), new SaveRestoreExecOpts { Argv = "/init y z", Timeout = 10_000_000_000 }));
            d.Call("postrestore exec", 1, new() { ["/init y z"] = ("", 0) }, () => StateControl.PostRestore(k));
            k.SaveRestoreExecConfig = null;

            // cuda-checkpoint.
            const string ck = "cuda-checkpoint";
            Action Presave(bool seq) => () => StateControl.PreSave(k, new SentryStateSaveOpts { CudaCheckpointPath = "/init", CudaCheckpointSequential = seq }, new SaveRestoreExecOpts());
            void PostResume() => StateControl.PostResume(k);
            k.NvidiaDriverVersion = new DriverVersion(550, 54, 14);
            d.Call("cuda presave 550", 1, new() { [ck + " --toggle --pid 2"] = ("", 0) }, Presave(false));
            d.Locks();
            d.Call("cuda postresume", 1, new() { [ck + " --toggle --pid 2"] = ("toggled\n", 0) }, PostResume);
            d.Locks();
            d.Call("cuda postresume again", 0, null, PostResume);

            k.NvidiaDriverVersion = new DriverVersion(570, 86, 15);
            d.Call("cuda presave 570 fail", 3, new()
            {
                [ck + " --get-state --pid 2"] = ("running\n", 0),
                [ck + " --get-state --pid 4"] = ("no cuda\n", 1),
                [ck + " --toggle --pid 2"] = ("toggle failed\n", 1),
            }, Presave(false));
            d.Locks();
            d.Call("cuda postresume none", 0, null, PostResume);

            k.NvidiaDriverVersion = new DriverVersion(535, 104, 5);
            d.Call("cuda presave 535 undo", 3, new() { [ck + " --toggle --pid 2"] = ("", 0), [ck + " --toggle --pid 4"] = ("", 2) }, Presave(false));
            d.Locks();
            d.Call("cuda presave 535 sequential", 2, new() { [ck + " --toggle --pid 2"] = ("", 0), [ck + " --toggle --pid 4"] = ("", 0) }, Presave(true));
            d.Locks();
            d.Call("cuda postresume sequential", 3, new() { [ck + " --toggle --pid 2"] = ("", 0), [ck + " --toggle --pid 4"] = ("x\n", 5) }, PostResume);
            d.Locks();

            k.Pause();
            d.Call("cuda presave paused", 2, new() { [ck + " --toggle --pid 2"] = ("", 0), [ck + " --toggle --pid 4"] = ("", 0) }, Presave(false));
            o.Add($"= paused {(k.IsPaused() ? "true" : "false")}");
            d.Call("cuda postresume paused", 0, null, PostResume);
            k.Unpause();
            d.Call("cuda postrestore", 2, new() { [ck + " --toggle --pid 2"] = ("", 0), [ck + " --toggle --pid 4"] = ("", 0) }, () => StateControl.PostRestore(k));
            d.Locks();
            k.NvidiaDriverVersion = default;

            // TPU tasks.
            d.SetName(7, "libtpu000b000c");
            d.SetName(8, "libtpuzz");
            var ok = new TpuPb.ControlResponse { Success = true };
            var bad = new TpuPb.ControlResponse { Success = false, ErrorMessage = "bad state" };
            void PresaveTPU() => StateControl.PreSave(k, new SentryStateSaveOpts(), new SaveRestoreExecOpts());
            d.TpuCall("tpu presave", 6, ok, PresaveTPU);
            d.TpuCall("tpu postresume", 6, bad, PostResume);
            d.TpuCall("tpu postrestore", 6, ok, () => StateControl.PostRestore(k));
            f.Op("close 6 12");
            d.TpuCall("tpu presave closed", 6, null, PresaveTPU);
            d.TpuCall("tpu postresume closed", 6, null, PostResume);
            d.SetName(7, "libtpu000b0zzz");
            d.TpuCall("tpu presave badname", 6, null, PresaveTPU);

            f.Op("killall 0");
            d.HostLines();
            string[] golden = Golden.Lines("controlckpt", "ckpt.txt");
            for (int i = 0; i < Math.Min(golden.Length, o.Count); i++)
            {
                Assert.True(golden[i] == o[i], $"line {i + 1}: want {golden[i]}\n got {o[i]}");
            }
            Assert.Equal(golden.Length, o.Count);
        }
        finally
        {
            DeviceProxyHost.Current = old;
        }
    }
}
