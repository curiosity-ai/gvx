// Replays tests/golden/cgroupfs (oracle/kernelgolden/cgroupfs_golden_test.go):
// cgroup v2 and v1 hierarchies, the cgroup registry, task membership, and
// the cgroup files of procfs on the kernel fixture of KernelGoldenTests.cs.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Cgroup2fsPkg = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs;
using Cgroup2FilesystemType = Gvx.Sentry.Fsimpl.Cgroup2fs.FilesystemType;
using CgroupfsPkg = Gvx.Sentry.Fsimpl.Cgroupfs.Cgroupfs;
using CgroupfsFilesystemType = Gvx.Sentry.Fsimpl.Cgroupfs.FilesystemType;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using PgallocContextID = Gvx.Sentry.Pgalloc.ContextID;
using ProcFilesystemType = Gvx.Sentry.Fsimpl.Proc.FilesystemType;
using ProcPkg = Gvx.Sentry.Fsimpl.Proc.Proc;

namespace Gvx.Tests;

/// <summary>Runs the cgroup operations of the golden (Go cgroupfsDriver).</summary>
internal sealed class CgroupfsGoldenDriver(KernelTestFixture f)
{
    private static string D(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string Decode(string s) => s.Replace("_", " ", StringComparison.Ordinal).Replace("\\n", "\n", StringComparison.Ordinal);

    private static PathOperation Pop(KTask t, string path, bool follow, out VirtualDentry root)
    {
        root = t.FSContext().RootDirectory();
        return new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)), FollowFinalSymlink = follow };
    }

    private static string ErrLine(Errno err) => err == Errno.NOERRNO ? "ok" : $"err {D(KTask.ExtractErrno(err))}";

    private static string TypeOf(ushort mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFDIR => "d",
        Linux.S_IFREG => "f",
        Linux.S_IFLNK => "l",
        _ => "?",
    };

    private static string Stat(KTask t, string path, bool ino)
    {
        var pop = Pop(t, path, false, out VirtualDentry root);
        try
        {
            Errno err = t.Kernel().VFS().StatAt(t, t.Credentials(), ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st);
            if (err != Errno.NOERRNO)
            {
                return $"err {D(KTask.ExtractErrno(err))}";
            }
            string s = $"{TypeOf(st.Mode)} {Convert.ToString(st.Mode & 0xFFF, 8).PadLeft(4, '0')} {st.Nlink} {st.UID} {st.GID}";
            if (ino)
            {
                s += $" {st.DevMajor}:{st.DevMinor} {st.Ino}";
            }
            return s;
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private static Errno Read(KTask t, string path, out string text)
    {
        text = "";
        var pop = Pop(t, path, true, out VirtualDentry root);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                var data = new List<byte>();
                var buf = new byte[4096];
                while (true)
                {
                    err = fd!.Read(t, IOSequence.OfBytes(buf), default, out long n);
                    data.AddRange(buf.AsSpan(0, (int)n));
                    if (err == GoErr.EOF || (err == Errno.NOERRNO && n == 0))
                    {
                        break;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                text = Encoding.UTF8.GetString([.. data]);
                return Errno.NOERRNO;
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private static string Write(KTask t, string path, string data)
    {
        var pop = Pop(t, path, true, out VirtualDentry root);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)Linux.O_WRONLY };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return $"err {D(KTask.ExtractErrno(err))}";
            }
            try
            {
                err = fd!.Write(t, IOSequence.OfBytes(Encoding.UTF8.GetBytes(data)), default, out long n);
                return err != Errno.NOERRNO ? $"{D(n)} err {D(KTask.ExtractErrno(err))}" : D(n);
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private sealed class Collect : IIterDirentsCallback
    {
        public readonly List<string> Names = [];

        public Errno Handle(Dirent dirent)
        {
            string name = Encoding.UTF8.GetString(dirent.Name.Span);
            if (name != "." && name != "..")
            {
                Names.Add(name);
            }
            return Errno.NOERRNO;
        }
    }

    private static Errno List(KTask t, string path, out List<string> names)
    {
        names = [];
        var pop = Pop(t, path, true, out VirtualDentry root);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                var c = new Collect();
                err = fd!.IterDirents(t, c);
                names = c.Names;
                names.Sort(StringComparer.Ordinal);
                return err;
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    // Resolves a background cgroup handle: v2, or a v1 controller.
    private static Exception? Ctl(KTask t, string hier, string path, out Func<string, (string, Exception?)>? read, out Func<string, string, Exception?>? write)
    {
        read = null;
        write = null;
        Gvx.Sentry.Kernel.Kernel k = t.Kernel();
        IContext ctx = k.SupervisorContext();
        if (hier == "v2")
        {
            Exception? err = k.Cgroup2FS().FindCgroup(ctx, path, out ICgroup2? cg);
            if (err is not null)
            {
                return err;
            }
            read = n => (cg!.ReadControl(ctx, n, out string v) is { } e ? ("", e) : (v, null));
            write = (n, v) => cg!.WriteControl(ctx, n, v);
            return null;
        }
        if (!CgroupControllerType.TryParse(hier, out string ctype))
        {
            return new CgroupException("no such cgroup controller");
        }
        Exception? ferr = k.CgroupRegistry()!.FindCgroup(ctx, ctype, path, out Cgroup c);
        if (ferr is not null)
        {
            return ferr;
        }
        read = n => (c.Impl.ReadControl(ctx, n, out string v) is { } e ? ("", e) : (v, null));
        write = (n, v) => c.Impl.WriteControl(ctx, n, v);
        return null;
    }

    public void Setup() =>
        f.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            vfsObj.MustRegisterFilesystemType(ProcPkg.Name, new ProcFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            vfsObj.MustRegisterFilesystemType(CgroupfsPkg.Name, new CgroupfsFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            vfsObj.MustRegisterFilesystemType(Cgroup2fsPkg.Name, new Cgroup2FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            foreach (string p in new[] { "/proc", "/cg2", "/cpu", "/multi", "/named", "/pids", "/dev" })
            {
                var pop = Pop(t, p, false, out VirtualDentry root);
                var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
                Errno err = vfsObj.MkdirAt(t, t.Credentials(), ref pop, ref mopts);
                root.DecRef(t);
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"MkdirAt({p}): {err}");
                }
            }
            var ppop = Pop(t, "/proc", false, out VirtualDentry proot);
            Errno merr = vfsObj.MountAt(t, t.Credentials(), "none", ref ppop, ProcPkg.Name, new MountOptions(), out _);
            proot.DecRef(t);
            if (merr != Errno.NOERRNO)
            {
                throw new InvalidOperationException("MountAt(/proc)");
            }
        });

    public void Op(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (fs[0])
        {
            case "fork":
            case "clone":
            case "exit":
            case "wait":
            case "setns":
            case "unshare":
                f.Op(line);
                return;
        }
        f.Out.Add("> " + line);
        if (fs[0] == "quiesce")
        {
            f.Quiesce();
            return;
        }
        if (fs[0] == "dump")
        {
            f.Dump();
            return;
        }
        int tid = int.Parse(fs[1], CultureInfo.InvariantCulture);
        var outLines = new List<string>();
        f.Run(tid, t => Do(t, fs, outLines));
        f.Out.AddRange(outLines);
        if (fs[0] == "cloneinto")
        {
            f.Dump();
        }
    }

    private static void Do(KTask t, string[] fs, List<string> outLines)
    {
        VirtualFilesystem vfsObj = t.Kernel().VFS();
        var creds = t.Credentials();
        switch (fs[0])
        {
            case "mount":
            case "umount":
            case "mkdir":
            case "rmdir":
            case "rename":
                {
                    string path = fs[0] switch
                    {
                        "mount" => fs[3],
                        "mkdir" => Decode(fs[2]),
                        _ => fs[2],
                    };
                    var pop = Pop(t, path, false, out VirtualDentry root);
                    try
                    {
                        Errno err;
                        switch (fs[0])
                        {
                            case "mount":
                                string data = fs[4] == "-" ? "" : fs[4];
                                err = vfsObj.MountAt(t, creds, "none", ref pop, fs[2],
                                    new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = data } }, out _);
                                break;
                            case "umount":
                                err = vfsObj.UmountAt(t, creds, ref pop, new UmountOptions());
                                break;
                            case "mkdir":
                                var mopts = new MkdirOptions { Mode = new FileMode((ushort)Convert.ToUInt32(fs[3], 8)) };
                                err = vfsObj.MkdirAt(t, creds, ref pop, ref mopts);
                                break;
                            case "rmdir":
                                err = vfsObj.RmdirAt(t, creds, ref pop);
                                break;
                            default:
                                var newpop = Pop(t, fs[3], false, out VirtualDentry root2);
                                try
                                {
                                    err = vfsObj.RenameAt(t, creds, ref pop, ref newpop, new RenameOptions());
                                }
                                finally
                                {
                                    root2.DecRef(t);
                                }
                                break;
                        }
                        outLines.Add("= " + ErrLine(err));
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                    break;
                }
            case "read":
            case "reads":
                {
                    Errno err = Read(t, fs[2], out string s);
                    if (err != Errno.NOERRNO)
                    {
                        outLines.Add($"= err {D(KTask.ExtractErrno(err))}");
                        break;
                    }
                    if (fs[0] == "reads")
                    {
                        string[] lines = (s.EndsWith('\n') ? s[..^1] : s).Split('\n');
                        Array.Sort(lines, StringComparer.Ordinal);
                        s = string.Join("\n", lines);
                    }
                    outLines.Add("= " + GoText.Quote(s));
                    break;
                }
            case "write":
                outLines.Add("= " + Write(t, fs[2], Decode(fs[3])));
                break;
            case "ls":
            case "lsi":
                {
                    Errno err = List(t, fs[2], out List<string> names);
                    if (err != Errno.NOERRNO)
                    {
                        outLines.Add($"= err {D(KTask.ExtractErrno(err))}");
                        break;
                    }
                    foreach (string n in names)
                    {
                        outLines.Add($"  {n} {Stat(t, fs[2] + "/" + n, fs[0] == "lsi")}");
                    }
                    outLines.Add($"= {names.Count}");
                    break;
                }
            case "stat":
                outLines.Add("= " + Stat(t, fs[2], true));
                break;
            case "openfd":
                {
                    var pop = Pop(t, fs[2], true, out VirtualDentry root);
                    try
                    {
                        var oopts = new OpenOptions { Flags = Convert.ToUInt32(fs[3], 16) };
                        Errno err = vfsObj.OpenAt(t, creds, ref pop, ref oopts, out FileDescription? fd);
                        if (err != Errno.NOERRNO)
                        {
                            outLines.Add("= " + ErrLine(err));
                            break;
                        }
                        try
                        {
                            err = t.NewFDFrom(0, fd!, default, out int n);
                            outLines.Add(err != Errno.NOERRNO ? "= " + ErrLine(err) : $"= {n}");
                        }
                        finally
                        {
                            fd!.DecRef(t);
                        }
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                    break;
                }
            case "cloneinto":
                {
                    var args = new CloneArgs { Flags = Linux.CLONE_INTO_CGROUP, ExitSignal = (ulong)Linux.SIGCHLD, Cgroup = ulong.Parse(fs[2], CultureInfo.InvariantCulture) };
                    Errno err = t.Clone(args, out ThreadID ntid, out _);
                    outLines.Add(err != Errno.NOERRNO ? "= " + ErrLine(err) : $"= {ntid.Value}");
                    break;
                }
            case "memcg":
                outLines.Add($"= {(uint)t.Value(PgallocContextID.CtxMemoryCgroupID)!}");
                break;
            case "ctlr":
            case "ctlw":
                {
                    Exception? err = Ctl(t, fs[2], fs[3], out var read, out var write);
                    if (err is not null)
                    {
                        outLines.Add($"= find err {GoText.Quote(err.Message)}");
                        break;
                    }
                    if (fs[0] == "ctlr")
                    {
                        (string v, Exception? rerr) = read!(fs[4]);
                        outLines.Add(rerr is not null ? $"= err {GoText.Quote(rerr.Message)}" : "= " + GoText.Quote(v));
                    }
                    else
                    {
                        Exception? werr = write!(fs[4], Decode(fs[5]));
                        outLines.Add(werr is not null ? $"= err {GoText.Quote(werr.Message)}" : "= ok");
                    }
                    break;
                }
            case "setxattr":
            case "getxattr":
            case "listxattr":
            case "removexattr":
                {
                    var pop = Pop(t, fs[2], false, out VirtualDentry root);
                    try
                    {
                        switch (fs[0])
                        {
                            case "setxattr":
                                outLines.Add("= " + ErrLine(vfsObj.SetXattrAt(t, creds, ref pop, new SetXattrOptions { Name = fs[3], Value = Encoding.UTF8.GetBytes(fs[4]) })));
                                break;
                            case "getxattr":
                                {
                                    Errno err = vfsObj.GetXattrAt(t, creds, ref pop, new GetXattrOptions { Name = fs[3], Size = 64 }, out ByteString v);
                                    outLines.Add(err != Errno.NOERRNO ? "= " + ErrLine(err) : "= " + GoText.Quote(Encoding.UTF8.GetString(v.Span)));
                                    break;
                                }
                            case "listxattr":
                                {
                                    Errno err = vfsObj.ListXattrAt(t, creds, ref pop, 256, out List<string>? names);
                                    if (err != Errno.NOERRNO)
                                    {
                                        outLines.Add("= " + ErrLine(err));
                                    }
                                    else
                                    {
                                        var sorted = names ?? [];
                                        sorted.Sort(StringComparer.Ordinal);
                                        outLines.Add("= " + string.Join(" ", sorted));
                                    }
                                    break;
                                }
                            default:
                                outLines.Add("= " + ErrLine(vfsObj.RemoveXattrAt(t, creds, ref pop, fs[3])));
                                break;
                        }
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                    break;
                }
            default:
                throw new InvalidOperationException($"unknown op {string.Join(" ", fs)}");
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class CgroupfsGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void MatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        var d = new CgroupfsGoldenDriver(f);
        try
        {
            string[] golden = Golden.Lines("cgroupfs", "cgroupfs.txt");
            f.Out.Clear();
            d.Setup();
            Assert.Empty(f.Out);
            int i = 0;
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.StartsWith("> ", line);
                int start = f.Out.Count;
                d.Op(line[2..]);
                for (int j = start; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.Equal(golden[i], f.Out[j]);
                }
            }
        }
        finally
        {
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
        }
    }

    // The pids charge of task creation (Go BenchmarkCgroupfs/ChargeFor)
    // allocates nothing, as in Go.
    [Fact]
    public void ChargeForDoesNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        try
        {
            var k = f.K;
            var t = f.Task(1);
            var sctx = k.SupervisorContext();
            VirtualFilesystem vfsObj = k.VFS();
            vfsObj.MustRegisterFilesystemType(CgroupfsPkg.Name, new CgroupfsFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            Assert.Equal(Errno.NOERRNO, vfsObj.MountDisconnected(sctx, t.Credentials(), "", CgroupfsPkg.Name,
                new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = "pids" } }, out _));
            bool ok = true;
            void Loop()
            {
                for (int j = 0; j < 256; j++)
                {
                    ok &= t.ChargeFor(t, CgroupControllerType.PIDs, CgroupResourceType.PID, 1, out bool charged, out Cgroup cg) == Errno.NOERRNO && charged;
                    ok &= cg.Charge(t, CgroupControllerType.PIDs, CgroupResourceType.PID, -1) == Errno.NOERRNO;
                    cg.DecRef(sctx);
                }
            }
            long allocated = Alloc.Min(Loop);
            Assert.True(ok);
            Assert.Equal(0, allocated);
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }
}
