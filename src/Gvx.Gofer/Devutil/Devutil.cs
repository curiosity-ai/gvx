// Port of pkg/devutil: devutil.go and context.go. A lisafs client for the
// /dev gofer connection.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Unet;
using FsutilPkg = Gvx.Fsutil.Fsutil;
using LisafsClient = Gvx.Lisafs.Client;
using LisafsConsts = Gvx.Lisafs.Lisafs;

namespace Gvx.Devutil;

/// <summary>The lisafs client for the /dev gofer connection (Go devutil.GoferClient).</summary>
public sealed class GoferClient
{
    private ClientFD _clientFD;
    private readonly int _hostFD;
    private readonly string _contName;

    private GoferClient(ClientFD clientFD, int hostFD, string contName)
    {
        _clientFD = clientFD;
        _hostFD = hostFD;
        _contName = contName;
    }

    /// <summary>
    /// Connects to the dev gofer server over fd and takes ownership of fd
    /// (Go NewGoferClient). contName names the owning container.
    /// </summary>
    public static Errno NewGoferClient(IContext ctx, string contName, int fd, out GoferClient? client)
    {
        client = null;
        ctx.UninterruptibleSleepStart();
        try
        {
            Errno err = Socket.NewSocket(fd, out Socket? sock);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"failed to create socket for dev gofer client: {err}");
                return err;
            }
            err = LisafsClient.NewClient(sock!, out LisafsClient? c, out Inode devInode, out int devHostFD);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"failed to create dev gofer client: {err}");
                return err;
            }
            client = new GoferClient(c!.NewFD(devInode.ControlFD), devHostFD, contName);
            return Errno.NOERRNO;
        }
        finally
        {
            ctx.UninterruptibleSleepFinish();
        }
    }

    /// <summary>Closes the connection, which closes every FD on it, and the host FD.</summary>
    public void Close()
    {
        _clientFD.Client.Close();
        if (_hostFD >= 0)
        {
            _ = Posix.Close(_hostFD);
        }
    }

    /// <summary>The name of the container that owns this gofer.</summary>
    public string ContainerName() => _contName;

    /// <summary>
    /// Returns the names of all dirents of /dev on the gofer. RPC failures
    /// throw with Go's error text.
    /// </summary>
    public Errno DirentNames(IContext ctx, out List<string> names)
    {
        names = [];
        if (_hostFD >= 0)
        {
            Errno herr = FsutilPkg.DirentNames(_hostFD, out List<ByteString> hostNames);
            foreach (ByteString n in hostNames)
            {
                names.Add(n.ToString());
            }
            return herr;
        }
        LisafsClient client = _clientFD.Client;
        Errno err = _clientFD.OpenAt((uint)Linux.O_RDONLY, out ulong openFDID, out _);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"failed to open dev from gofer: {ErrString(err)}");
        }
        try
        {
            ClientFD openFD = client.NewFD(openFDID);
            const int count = 64 * 1024;
            while (true)
            {
                err = openFD.Getdents64(count, out Dirent64[] dirents);
                if (err != Errno.NOERRNO)
                {
                    throw new IOException($"Getdents64 RPC failed: {ErrString(err)}");
                }
                if (dirents.Length == 0)
                {
                    break;
                }
                foreach (Dirent64 d in dirents)
                {
                    names.Add(Encoding.UTF8.GetString(d.Name.Bytes ?? []));
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            client.CloseFD(openFDID, true);
        }
    }

    /// <summary>
    /// Opens the device file at /dev/{relpath} on the gofer and returns its
    /// host FD (Go GoferClient.OpenAt). Only the access mode of flags counts.
    /// </summary>
    public Errno OpenAt(IContext ctx, string relpath, uint flags, out int hostFD)
    {
        hostFD = 0;
        flags &= Linux.O_ACCMODE;
        byte[] rel = Encoding.UTF8.GetBytes(relpath);
        if (_hostFD >= 0)
        {
            int r = Posix.Openat(_hostFD, rel, (int)flags | Linux.O_NOFOLLOW, 0);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            hostFD = r;
            return Errno.NOERRNO;
        }

        var components = new List<byte[]>(1);
        for (Fspath.Iterator pit = Fspath.Path.Parse(rel).Begin; pit.Ok(); pit = pit.Next())
        {
            components.Add(pit.Component.ToArray());
        }
        Errno err = _clientFD.WalkMultiple([.. components], out byte status, out Inode[] inodes);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"failed to walk {GoText.Quote(relpath)} from dev gofer FD");
            return err;
        }
        LisafsClient client = _clientFD.Client;
        int numInodes = inodes.Length;
        // Close intermediate FDs.
        for (int i = 0; i < numInodes - 1; i++)
        {
            client.NewFD(inodes[i].ControlFD).Close(false);
        }
        if (status != LisafsConsts.WalkSuccess)
        {
            if (numInodes != 0)
            {
                client.NewFD(inodes[numInodes - 1].ControlFD).Close(true);
            }
            Log.Infof($"failed to walk {GoText.Quote(relpath)} from dev gofer FD: after {numInodes} path components: {status}");
            return Errno.ENOENT;
        }
        ClientFD childFD = client.NewFD(inodes[numInodes - 1].ControlFD);
        err = childFD.OpenAt(flags, out ulong childOpenFD, out int childHostFD);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"failed to open {GoText.Quote(relpath)} from child FD");
            client.CloseFD(childFD.ID, true);
            return err;
        }
        client.CloseFD(childFD.ID, false);
        client.CloseFD(childOpenFD, true);
        hostFD = childHostFD;
        return Errno.NOERRNO;
    }

    private static string ErrString(Errno e) => e.Message();
}

/// <summary>Provides a GoferClient for a container (Go devutil.GoferClientProvider).</summary>
public interface IGoferClientProvider
{
    /// <summary>Returns the gofer client of the container named contName, or null.</summary>
    GoferClient? GetDevGoferClient(string contName);
}

/// <summary>Context keys and accessors of pkg/devutil.</summary>
public static class Devutil
{
    /// <summary>Context.Value keys of this package (Go devutil.contextID).</summary>
    public enum ContextID
    {
        /// <summary>The key for a /dev gofer client.</summary>
        CtxDevGoferClient,

        /// <summary>The key for a GoferClientProvider.</summary>
        CtxDevGoferClientProvider,
    }

    private static readonly object s_client = ContextID.CtxDevGoferClient;
    private static readonly object s_provider = ContextID.CtxDevGoferClientProvider;

    /// <summary>Returns the device gofer client of ctx, or null.</summary>
    public static GoferClient? GoferClientFromContext(IContext ctx) => ctx.Value(s_client) as GoferClient;

    /// <summary>Returns the GoferClientProvider of ctx, or null.</summary>
    public static IGoferClientProvider? GoferClientProviderFromContext(IContext ctx) => ctx.Value(s_provider) as IGoferClientProvider;
}
