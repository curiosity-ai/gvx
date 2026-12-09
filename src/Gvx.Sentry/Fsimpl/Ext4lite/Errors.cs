// Port of pkg/sentry/fsimpl/ext4lite/errors.go and errors_vfs.go, plus the Go
// error values of the engine.
//
// The engine returns Go errors: linuxerr values, fmt.Errorf wraps with %w,
// errors.Join, sentinel errors, and host os errors. Ext4Error keeps that
// chain so that messages, errors.Is, and errors.As behave as in Go. A nil Go
// error is a null Ext4Error. Plain linuxerr values are cached, so the hot
// paths that return ENOENT or ENOSPC allocate nothing.

using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Errors;
using ChunkcachePkg = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>A Go error value of the ext4lite engine.</summary>
public sealed class Ext4Error
{
    private static readonly Ext4Error?[] s_linux = new Ext4Error?[256];

    private Ext4Error(string message, Errno linux, Errno host, Ext4Error? w1, Ext4Error? w2, Ext4Error[]? joined)
    {
        Message = message;
        Linux = linux;
        Host = host;
        W1 = w1;
        W2 = w2;
        Joined = joined;
    }

    /// <summary>The Error() text.</summary>
    public string Message { get; }

    /// <summary>The Linux errno when this value is a linuxerr error, else 0.</summary>
    internal Errno Linux { get; }

    /// <summary>The host errno when this value is a host os error, else 0.</summary>
    internal Errno Host { get; }

    internal Ext4Error? W1 { get; }

    internal Ext4Error? W2 { get; }

    internal Ext4Error[]? Joined { get; }

    /// <summary>The linuxerr error of errno e (cached).</summary>
    public static Ext4Error Of(Errno e)
    {
        uint i = (uint)e;
        if (i < (uint)s_linux.Length)
        {
            return s_linux[i] ??= new Ext4Error(e.Message(), e, 0, null, null, null);
        }
        return new Ext4Error(e.Message(), e, 0, null, null, null);
    }

    /// <summary>errors.New(message).</summary>
    public static Ext4Error New(string message) => new(message, 0, 0, null, null, null);

    /// <summary>fmt.Errorf with one %w verb: message is the full text.</summary>
    public static Ext4Error Wrap(string message, Ext4Error wrapped) => new(message, 0, 0, wrapped, null, null);

    /// <summary>fmt.Errorf with two %w verbs, or an error whose Unwrap returns two errors.</summary>
    public static Ext4Error Wrap2(string message, Ext4Error a, Ext4Error b) => new(message, 0, 0, a, b, null);

    /// <summary>A host os error with errno e and the Go text of the failed call.</summary>
    public static Ext4Error HostErr(string message, Errno e) => new(message, 0, e, null, null, null);

    /// <summary>errors.Join: null when every error is null.</summary>
    public static Ext4Error? Join(params ReadOnlySpan<Ext4Error?> errs)
    {
        int n = 0;
        foreach (Ext4Error? e in errs)
        {
            if (e is not null)
            {
                n++;
            }
        }
        if (n == 0)
        {
            return null;
        }
        var list = new Ext4Error[n];
        var sb = new StringBuilder();
        int k = 0;
        foreach (Ext4Error? e in errs)
        {
            if (e is null)
            {
                continue;
            }
            if (k > 0)
            {
                sb.Append('\n');
            }
            sb.Append(e.Message);
            list[k++] = e;
        }
        return new Ext4Error(sb.ToString(), 0, 0, null, null, list);
    }

    /// <summary>errors.Join over a list.</summary>
    public static Ext4Error? JoinList(List<Ext4Error?>? errs) =>
        errs is null ? null : Join(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(errs));

    /// <summary>errors.Is against a sentinel value.</summary>
    public bool Is(Ext4Error target)
    {
        if (ReferenceEquals(this, target))
        {
            return true;
        }
        if (target.Linux != 0 && Linux == target.Linux)
        {
            return true;
        }
        if (W1 is not null && W1.Is(target))
        {
            return true;
        }
        if (W2 is not null && W2.Is(target))
        {
            return true;
        }
        if (Joined is not null)
        {
            foreach (Ext4Error e in Joined)
            {
                if (e.Is(target))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>errors.Is(err, linuxerr.X).</summary>
    public bool Is(Errno e) => FindLinux() == e && e != 0 || IsDeep(e);

    private bool IsDeep(Errno e)
    {
        if (Linux == e && e != 0)
        {
            return true;
        }
        if (W1 is not null && W1.IsDeep(e))
        {
            return true;
        }
        if (W2 is not null && W2.IsDeep(e))
        {
            return true;
        }
        if (Joined is not null)
        {
            foreach (Ext4Error x in Joined)
            {
                if (x.IsDeep(e))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>
    /// errors.As(err, *gverrors.Error): the first linuxerr error of the chain
    /// in Go's depth-first order, or 0.
    /// </summary>
    public Errno FindLinux()
    {
        if (Linux != 0)
        {
            return Linux;
        }
        Errno r;
        if (W1 is not null && (r = W1.FindLinux()) != 0)
        {
            return r;
        }
        if (W2 is not null && (r = W2.FindLinux()) != 0)
        {
            return r;
        }
        if (Joined is not null)
        {
            foreach (Ext4Error x in Joined)
            {
                if ((r = x.FindLinux()) != 0)
                {
                    return r;
                }
            }
        }
        return 0;
    }

    /// <summary>The first host errno of the chain, or 0.</summary>
    public Errno FindHost()
    {
        if (Host != 0)
        {
            return Host;
        }
        Errno r;
        if (W1 is not null && (r = W1.FindHost()) != 0)
        {
            return r;
        }
        if (W2 is not null && (r = W2.FindHost()) != 0)
        {
            return r;
        }
        if (Joined is not null)
        {
            foreach (Ext4Error x in Joined)
            {
                if ((r = x.FindHost()) != 0)
                {
                    return r;
                }
            }
        }
        return 0;
    }

    /// <summary>Reports whether the chain holds a linuxerrWrap (a translated host error).</summary>
    internal bool IsHostWrap { get; private init; }

    private bool FindHostWrap()
    {
        if (IsHostWrap)
        {
            return true;
        }
        if (W1 is not null && W1.FindHostWrap())
        {
            return true;
        }
        if (W2 is not null && W2.FindHostWrap())
        {
            return true;
        }
        if (Joined is not null)
        {
            foreach (Ext4Error x in Joined)
            {
                if (x.FindHostWrap())
                {
                    return true;
                }
            }
        }
        return false;
    }

    public override string ToString() => Message;

    /// <summary>
    /// hostError: translates an error of the host file into a Linux error.
    /// A full host volume becomes ENOSPC; every other failure becomes EIO, and
    /// the host text stays in the chain.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static Ext4Error? HostError(Ext4Error? err)
    {
        if (err is null)
        {
            return null;
        }
        if (err.FindHostWrap())
        {
            return err;
        }
        Errno host = err.FindHost();
        Errno e = host != 0 && ChunkcachePkg.IsHostDiskFull(host) ? Errno.ENOSPC : Errno.EIO;
        Ext4Error le = Of(e);
        return new Ext4Error($"{le.Message} (host: {err.Message})", 0, 0, le, err, null) { IsHostWrap = true };
    }

    /// <summary>
    /// toLinuxErr: converts an engine or host error into the plain linuxerr
    /// value a vfs method returns. A wait for held space becomes ENOSPC, and
    /// an error without a Linux error becomes EIO.
    /// </summary>
    internal static Errno ToLinuxErr(Ext4Error? err)
    {
        if (err is null)
        {
            return Errno.NOERRNO;
        }
        Errno e = err.FindLinux();
        if (e != 0)
        {
            return e;
        }
        if (err.Is(Ext4lite.ErrSpaceHeld))
        {
            return Errno.ENOSPC;
        }
        return Errno.EIO;
    }
}

public static partial class Ext4lite
{
    /// <summary>
    /// errSpaceHeld reports that the volume has no allocatable block or inode,
    /// but freed blocks or inodes wait for the next flush.
    /// </summary>
    internal static readonly Ext4Error ErrSpaceHeld = Ext4Error.New("ext4lite: free space waits for the next flush");

    /// <summary>Wraps EUCLEAN with a description of the failed check.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static Ext4Error Corrupt(string what) =>
        Ext4Error.Wrap($"ext4lite: {what}: {Errno.EUCLEAN.Message()}", Ext4Error.Of(Errno.EUCLEAN));

    /// <summary>Linux error value e.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Ext4Error L(Errno e) => Ext4Error.Of(e);

    /// <summary>linuxerr.Equals(e, err).</summary>
    internal static bool LinuxIs(Errno e, Ext4Error? err) => err is not null && err.Linux == e;

    /// <summary>
    /// The Errno that carries errSpaceHeld through the Errno-typed copy paths
    /// of a write, so the write retries after a flush (Go keeps the error).
    /// </summary>
    internal const Errno SpaceHeldErrno = (Errno)(GoErr.Base + 0x100);

    /// <summary>HoldErrno: errSpaceHeld as SpaceHeldErrno, everything else as toLinuxErr.</summary>
    internal static Errno HoldErrno(Ext4Error? err) =>
        err is not null && err.Is(ErrSpaceHeld) ? SpaceHeldErrno : Ext4Error.ToLinuxErr(err);

    /// <summary>toWriteOpErr: keeps errSpaceHeld and translates everything else.</summary>
    internal static Ext4Error? ToWriteOpErr(Ext4Error? err)
    {
        if (err is not null && err.Is(ErrSpaceHeld))
        {
            return err;
        }
        Errno e = Ext4Error.ToLinuxErr(err);
        return e == Errno.NOERRNO ? null : Ext4Error.Of(e);
    }
}
