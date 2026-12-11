// Port of pkg/control/client/client.go.

using Gvx.Errors;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Control.Client;

/// <summary>Package-level functions of pkg/control/client.</summary>
public static class Client
{
    /// <summary>Connects to the control server at addr and wraps the socket in a urpc client (Go: ConnectTo).</summary>
    public static Errno ConnectTo(string addr, out UrpcClient? client)
    {
        client = null;
        Errno err = UnetSocket.Connect(addr, false, out UnetSocket? conn);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        client = new UrpcClient(conn!);
        return Errno.NOERRNO;
    }
}
