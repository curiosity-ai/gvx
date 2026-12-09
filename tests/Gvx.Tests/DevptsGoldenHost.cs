// The hostfd.txt section of the devpts golden: host pipes and files
// imported with pkg/sentry/fsimpl/host and pkg/sentry/fdimport (Go
// setupHost and the hpipe, hsock, hfile, hwrite, hread, hclose, and fdimport
// operations in oracle/kernelgolden/devpts_golden_test.go).

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fdimport;
using Gvx.Sentry.Fsimpl.Host;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FD = Gvx.Fd.FD;
using FdimportPkg = Gvx.Sentry.Fdimport.Fdimport;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;

namespace Gvx.Tests;

internal sealed partial class DevptsGoldenDriver
{
    private readonly Dictionary<string, int> _hosts = [];
    private string? _tmp;

    partial void SetupHostSection(string file, ref bool done)
    {
        if (file != "hostfd.txt")
        {
            return;
        }
        var vfsObj = F.K.VFS();
        Assert.Equal(Errno.NOERRNO, HostPkg.NewFilesystem(vfsObj, out var hostFS));
        F.K.SetHostMount(vfsObj.NewDisconnectedMount(hostFS!, null, new MountOptions()));
        hostFS!.DecRef(F.K.SupervisorContext());
        _tmp = Directory.CreateTempSubdirectory("devpts_golden").FullName;
        done = true;
    }

    /// <summary>Closes the host fds and files the host section kept.</summary>
    partial void CleanupHostSection()
    {
        foreach (int fd in _hosts.Values)
        {
            Posix.Close(fd);
        }
        _hosts.Clear();
        if (_tmp is not null)
        {
            Directory.Delete(_tmp, true);
            _tmp = null;
        }
    }

    // Imports hostFD into task 1's fd table as name (Go importHost).
    private void ImportHost(int hostFD, string name)
    {
        var sctx = F.K.SupervisorContext();
        Errno err = HostPkg.NewFD(sctx, F.K.HostMount()!, hostFD, new NewFDOptions { VirtualOwner = true }, out FileDescription? file);
        if (err != Errno.NOERRNO)
        {
            F.Out.Add($"= drv -{(int)err}");
            return;
        }
        try
        {
            Name(file!, name);
            err = F.Task(1).FDTable()!.NewFD(sctx, 0, file!, default, out int fd);
            Assert.Equal(Errno.NOERRNO, err);
            F.Out.Add(string.Create(CultureInfo.InvariantCulture, $"= drv {fd}"));
        }
        finally
        {
            file!.DecRef(sctx);
        }
    }

    partial void HostOp(string[] fs, string line, ref bool handled)
    {
        switch (fs[0])
        {
            case "hpipe":
                {
                    F.Out.Add("> " + line);
                    Assert.True(Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w) >= 0);
                    (int imported, int kept) = fs[2] == "w" ? (w, r) : (r, w);
                    Assert.True(Posix.Fcntl(kept, 4 /* F_SETFL */, Posix.Fcntl(kept, 3 /* F_GETFL */, 0) | 0x800) >= 0);
                    _hosts[fs[1]] = kept;
                    ImportHost(imported, "h" + fs[1]);
                    break;
                }
            case "hsock":
                {
                    F.Out.Add("> " + line);
                    Assert.True(Posix.Socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | 0x80000, 0, out int imported, out int kept) >= 0);
                    Assert.True(Posix.Fcntl(kept, 4 /* F_SETFL */, Posix.Fcntl(kept, 3 /* F_GETFL */, 0) | 0x800) >= 0);
                    _hosts[fs[1]] = kept;
                    ImportHost(imported, "h" + fs[1]);
                    break;
                }
            case "hfile":
                {
                    F.Out.Add("> " + line);
                    string path = Path.Combine(_tmp!, fs[1]);
                    var data = new byte[int.Parse(fs[2], CultureInfo.InvariantCulture)];
                    for (int i = 0; i < data.Length; i++)
                    {
                        data[i] = (byte)(i * 7 + 3);
                    }
                    // os.WriteFile(path, data, 0o600).
                    byte[] cpath = System.Text.Encoding.UTF8.GetBytes(path + "\0");
                    int wfd = Posix.Open(cpath, 0x1 | 0x40 | 0x80 | 0x80000 /* O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC */, 0x180);
                    Assert.True(wfd >= 0);
                    Assert.Equal(data.Length, Posix.Write(wfd, data));
                    Posix.Close(wfd);
                    int hfd = Posix.Open(cpath, 0x2 | 0x80000 /* O_RDWR|O_CLOEXEC */, 0);
                    Assert.True(hfd >= 0);
                    ImportHost(hfd, "h" + fs[1]);
                    break;
                }
            case "hwrite":
                {
                    F.Out.Add("> " + line);
                    long n = Posix.Write(_hosts[fs[1]], Bytes(fs[2]));
                    F.Out.Add(string.Create(CultureInfo.InvariantCulture, $"= drv {n}"));
                    break;
                }
            case "hread":
                {
                    F.Out.Add("> " + line);
                    var buf = new byte[int.Parse(fs[2], CultureInfo.InvariantCulture)];
                    long n;
                    do
                    {
                        n = Posix.Read(_hosts[fs[1]], buf);
                    }
                    while (n == -(long)Errno.EINTR);
                    F.Out.Add(n < 0
                        ? string.Create(CultureInfo.InvariantCulture, $"= drv {n}")
                        : string.Create(CultureInfo.InvariantCulture, $"= drv {n} {Data(buf.AsSpan(0, (int)n))}"));
                    break;
                }
            case "hclose":
                F.Out.Add("> " + line);
                Posix.Close(_hosts[fs[1]]);
                _hosts.Remove(fs[1]);
                break;
            case "fdimport":
                {
                    F.Out.Add("> " + line);
                    var fds = new Dictionary<int, FD>();
                    var names = new SortedDictionary<int, string>();
                    for (int i = 1; i + 1 < fs.Length; i += 2)
                    {
                        int app = int.Parse(fs[i], CultureInfo.InvariantCulture);
                        fds[app] = FD.New(_hosts[fs[i + 1]]);
                        names[app] = fs[i + 1];
                        _hosts.Remove(fs[i + 1]);
                    }
                    var sctx = F.K.SupervisorContext();
                    var fdt = F.Task(1).FDTable()!;
                    Errno err = FdimportPkg.Import(sctx, fdt, fds, new ImportOptions { UID = new KUID(AuthPkg.NoID), GID = new KGID(AuthPkg.NoID) }, out _);
                    Assert.Equal(Errno.NOERRNO, err);
                    foreach (var (app, name) in names)
                    {
                        var file = fdt.Get(app, out _)!;
                        Name(file, "i" + name);
                        file.DecRef(sctx);
                    }
                    F.Out.Add("= drv 0");
                    break;
                }
            default:
                return;
        }
        handled = true;
    }
}
