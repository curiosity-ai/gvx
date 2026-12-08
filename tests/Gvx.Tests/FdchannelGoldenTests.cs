// Differential tests for Gvx.Fdchannel (Go: pkg/fdchannel) against tests/golden/fdchannel.

using Gvx.Errors;
using Gvx.Fdchannel;
using Gvx.Interop;

namespace Gvx.Tests;

public sealed class FdchannelGoldenTests
{
    private sealed class Ep(Endpoint e) : IDisposable
    {
        public Endpoint E => e;

        public void Dispose() => e.Destroy();
    }

    private static Endpoint E(HostScript s, string n) => ((Ep)s.Extra[n]).E;

    private delegate Errno Recv(out int fd);

    private static string DoRecv(HostScript s, string slot, Recv recv)
    {
        try
        {
            Errno e = recv(out int fd);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            s.Put(slot, fd);
            return "0";
        }
        catch (FdchannelException ex)
        {
            return "error: " + ex.Message;
        }
    }

    internal static readonly Dictionary<string, HostOp> Ops = new()
    {
        ["fdpair"] = (s, a) =>
        {
            Errno e = Gvx.Fdchannel.Fdchannel.NewConnectedSockets(out int x, out int y);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            s.Put(a[0], x);
            s.Put(a[1], y);
            return "0";
        },
        ["ep"] = (s, a) =>
        {
            s.Extra[a[0]] = new Ep(new Endpoint((int)s.Fd(a[1]).Release()));
            return "0";
        },
        ["sendfd"] = (s, a) => HostScript.Err(E(s, a[0]).SendFD(s.Raw(a[1]))),
        ["recvfd"] = (s, a) => DoRecv(s, a[1], E(s, a[0]).RecvFD),
        ["recvfdnb"] = (s, a) => DoRecv(s, a[1], E(s, a[0]).RecvFDNonblock),
        ["epshutdown"] = (s, a) =>
        {
            E(s, a[0]).Shutdown();
            return "0";
        },
        ["epdestroy"] = (s, a) =>
        {
            E(s, a[0]).Destroy();
            s.Extra.Remove(a[0]);
            return "0";
        },
    };

    [Fact]
    public void Script() => HostScript.Run("fdchannel", "script.txt", Ops);

    [Fact]
    public void SendRecvDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "SCM_RIGHTS on Linux");
        Assert.Equal(Errno.NOERRNO, Gvx.Fdchannel.Fdchannel.NewConnectedSockets(out int x, out int y));
        var a = new Endpoint(x);
        var b = new Endpoint(y);
        try
        {
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    if (a.SendFD(x) != Errno.NOERRNO || b.RecvFD(out int fd) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException();
                    }
                    Posix.Close(fd);
                }
            });
            Assert.Equal(0, bytes);
        }
        finally
        {
            a.Destroy();
            b.Destroy();
        }
    }
}
