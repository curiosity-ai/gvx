// VFS object operations of the kernelsave scenarios: the "vfs <op>" lines
// of oracle/kernelgolden/kernel_savevfs_test.go.

using System.Globalization;
using Gvx.Segment;
using Gvx.Sentry.Fsimpl;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

/// <summary>Runs the "vfs" lines of the kernelsave scenarios (Go kernelVfsOp).</summary>
internal static class KernelSaveVfs
{
    private static long N(string s) => s.StartsWith("0x", StringComparison.Ordinal)
        ? Convert.ToInt64(s[2..], 16)
        : long.Parse(s, CultureInfo.InvariantCulture);

    private static string Errno(Errors.Errno err) => err == Errors.Errno.NOERRNO
        ? "0"
        : (-(long)KTask.ExtractErrno(err)).ToString(CultureInfo.InvariantCulture);

    /// <summary>Runs one vfs operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> vfs " + line);
        var fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        int tid = 1;
        if (fs[0] is "flock" or "lock")
        {
            tid = (int)N(fs[1]);
            fs.RemoveAt(1);
        }
        VirtualFilesystem vfsObj = f.K.VFS();
        string output = "";
        f.Run(tid, t =>
        {
            FileDescription File(int i) => t.GetFile((int)N(fs[i])) ?? throw new InvalidOperationException($"no fd {fs[i]} in {line}");
            void NewFD(Errors.Errno err, FileDescription? fd)
            {
                if (err != Errors.Errno.NOERRNO)
                {
                    output = Errno(err);
                    return;
                }
                try
                {
                    err = t.NewFDFrom(0, fd!, default, out int n);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"NewFDFrom: {err}");
                    }
                    output = n.ToString(CultureInfo.InvariantCulture);
                }
                finally
                {
                    fd!.DecRef(t);
                }
            }
            switch (fs[0])
            {
                case "epoll":
                {
                    Errors.Errno err = vfsObj.NewEpollInstanceFD(t, out FileDescription? fd);
                    NewFD(err, fd);
                    break;
                }
                case "ctl":
                {
                    FileDescription epfd = File(1);
                    FileDescription target = File(3);
                    try
                    {
                        var ep = (EpollInstance)epfd.Impl();
                        var ev = new EpollEvent { Events = (uint)N(fs[4]), Data0 = (int)N(fs[5]) };
                        int num = (int)N(fs[3]);
                        Errors.Errno err = N(fs[2]) switch
                        {
                            Abi.Linux.EPOLL_CTL_ADD => ep.AddInterest(target, num, ev),
                            Abi.Linux.EPOLL_CTL_DEL => ep.DeleteInterest(target, num),
                            Abi.Linux.EPOLL_CTL_MOD => ep.ModifyInterest(target, num, ev),
                            _ => Errors.Errno.NOERRNO,
                        };
                        output = Errno(err);
                    }
                    finally
                    {
                        target.DecRef(t);
                        epfd.DecRef(t);
                    }
                    break;
                }
                case "wait":
                {
                    FileDescription epfd = File(1);
                    try
                    {
                        int max = (int)N(fs[2]);
                        var evs = new EpollEvent[max];
                        int n = ((EpollInstance)epfd.Impl()).ReadEvents(evs, max);
                        output = string.Join(' ', evs.Take(n).Select(e => $"0x{e.Events:x}:{e.Data0}"));
                    }
                    finally
                    {
                        epfd.DecRef(t);
                    }
                    break;
                }
                case "inotify":
                {
                    Errors.Errno err = Inotify.New(t, vfsObj, (uint)Abi.Linux.O_NONBLOCK, out FileDescription? fd);
                    NewFD(err, fd);
                    break;
                }
                case "eventfd":
                {
                    Errors.Errno err = Gvx.Sentry.Fsimpl.Eventfd.Eventfd.New(t, vfsObj, (ulong)N(fs[1]), N(fs[2]) == 1, (uint)(Abi.Linux.O_RDWR | Abi.Linux.O_NONBLOCK), out FileDescription? fd);
                    NewFD(err, fd);
                    break;
                }
                case "signalfd":
                {
                    // signalfd <mask>: a signalfd of task 1.
                    Errors.Errno err = Gvx.Sentry.Fsimpl.Signalfd.Signalfd.New(vfsObj, t, new Abi.SignalSet((ulong)N(fs[1])), (uint)(Abi.Linux.O_RDWR | Abi.Linux.O_NONBLOCK), out FileDescription? fd);
                    NewFD(err, fd);
                    break;
                }
                case "watch":
                {
                    FileDescription ifd = File(1);
                    FileDescription dir = File(2);
                    VirtualDentry root = t.FSContext().RootDirectory();
                    try
                    {
                        var pop = new PathOperation { Root = root, Start = dir.VirtualDentry(), Path = Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(fs[3])) };
                        Errors.Errno err = vfsObj.GetDentryAt(t, t.Credentials(), ref pop, new GetDentryOptions(), out VirtualDentry d);
                        if (err != Errors.Errno.NOERRNO)
                        {
                            output = Errno(err);
                            return;
                        }
                        try
                        {
                            output = ((Inotify)ifd.Impl()).AddWatch(d.Dentry, (uint)N(fs[4])).ToString(CultureInfo.InvariantCulture);
                        }
                        finally
                        {
                            d.DecRef(t);
                        }
                    }
                    finally
                    {
                        root.DecRef(t);
                        dir.DecRef(t);
                        ifd.DecRef(t);
                    }
                    break;
                }
                case "flock":
                {
                    FileDescription fd = File(1);
                    try
                    {
                        output = Errno(fd.LockBSD(t, t.TGIDInRoot().Value, (LockType)N(fs[2]), false));
                    }
                    finally
                    {
                        fd.DecRef(t);
                    }
                    break;
                }
                case "lock":
                {
                    FileDescription fd = File(1);
                    try
                    {
                        var r = new Range<ulong>((ulong)N(fs[3]), (ulong)N(fs[4]));
                        output = Errno(fd.LockPOSIX(t, t.FDTable()!, t.TGIDInRoot().Value, (LockType)N(fs[2]), r, false));
                    }
                    finally
                    {
                        fd.DecRef(t);
                    }
                    break;
                }
                default:
                    throw new InvalidOperationException($"unknown vfs op {line}");
            }
        });
        f.Out.Add("= " + output);
    }
}
