// Port of pkg/eventfd/eventfd.go and eventfd_unsafe.go. Linux only.
//
// The memory-mapped write path copies with Gvx.Interop.SafecopyHost where it
// is installed (linux/amd64), so a fault returns GoErr.SafecopySegv or
// GoErr.SafecopyBus as Go's safecopy.CopyOut does. Elsewhere it writes
// straight to the address and does not recover from a fault.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx;

/// <summary>A Go error from pkg/eventfd that is not an errno.</summary>
public sealed class EventfdException(string message) : IOException(message);

/// <summary>Controls eventfd memory-mapped I/O (Go: eventfd.MMIOController).</summary>
public interface IMMIOController
{
    /// <summary>Reports whether a write to the MMIO address can succeed.</summary>
    bool Enabled();

    /// <summary>Called when the associated Eventfd is closed.</summary>
    void Close(Eventfd ev);
}

/// <summary>A Linux eventfd (Go: eventfd.Eventfd, a value type).</summary>
public struct Eventfd
{
    private const int SizeofUint64 = 8;

    private int _fd;
    private nint _mmioAddr;
    private IMMIOController? _mmioCtrl;

    private Eventfd(int fd) => _fd = fd;

    /// <summary>Creates a non-blocking eventfd. Throws EventfdException if eventfd2 fails.</summary>
    public static Errno Create(out Eventfd ev)
    {
        ev = default;
        long r = Posix.RawSyscall6(Sysno.Eventfd2, 0, 0, 0, 0, 0, 0);
        if (r < 0)
        {
            throw new EventfdException($"failed to create eventfd: {HostErrno.FromResult(r)}");
        }
        int fd = (int)r;
        int fl = Posix.Fcntl(fd, 3 /* F_GETFL */, 0);
        int s = fl < 0 ? fl : Posix.Fcntl(fd, 4 /* F_SETFL */, fl | 0x800 /* O_NONBLOCK */);
        if (s < 0)
        {
            Posix.Close(fd);
            return HostErrno.FromResult(s);
        }
        ev = new Eventfd(fd);
        return Errno.NOERRNO;
    }

    /// <summary>Wraps an existing eventfd descriptor.</summary>
    public static Eventfd Wrap(int fd) => new(fd);

    /// <summary>Closes the eventfd.</summary>
    public readonly Errno Close()
    {
        _mmioCtrl?.Close(this);
        return HostErrno.FromResult(Posix.Close(_fd));
    }

    /// <summary>dup(2)s the descriptor. Throws EventfdException with Go's message on failure.</summary>
    public readonly Eventfd Dup()
    {
        int other = Posix.Dup(_fd);
        if (other < 0)
        {
            // Go formats the returned descriptor (-1) rather than the error.
            throw new EventfdException("failed to dup: -1");
        }
        return new Eventfd(other);
    }

    /// <summary>Alerts users of the eventfd (Write(1)).</summary>
    public readonly Errno Notify() => Write(1);

    /// <summary>Adds val to the eventfd counter. A short or failed write throws, as Go panics.</summary>
    public readonly Errno Write(ulong val)
    {
        Span<byte> buf = stackalloc byte[SizeofUint64];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
        if (_mmioAddr != 0 && _mmioCtrl!.Enabled())
        {
            buf.CopyTo(HostMemory.Span(_mmioAddr, SizeofUint64));
            return Errno.NOERRNO;
        }
        while (true)
        {
            long n = Posix.RawWrite(_fd, buf);
            Errno err = HostErrno.FromResult(n);
            if (err == Errno.EINTR)
            {
                continue;
            }
            if (err != Errno.NOERRNO || n != SizeofUint64)
            {
                ThrowBadWrite(n, err);
            }
            return err;
        }
    }

    private static void ThrowBadWrite(long n, Errno err) =>
        throw new InvalidOperationException($"bad write to eventfd: got {n} bytes, wanted {SizeofUint64} with error {err}");

    /// <summary>Like Write, but only through the MMIO address. Throws EventfdException when it cannot.</summary>
    public readonly Errno MMIOWrite(ulong val)
    {
        if (_mmioAddr == 0)
        {
            throw new EventfdException("no MMIO address set");
        }
        if (!_mmioCtrl!.Enabled())
        {
            throw new EventfdException("MMIO is temporarily disabled");
        }
        if (SafecopyHost.Enabled)
        {
            Span<byte> buf = stackalloc byte[SizeofUint64];
            BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
            SafecopyHost.CopyOut(_mmioAddr, buf, out SafecopyResult f);
            return f.Signal == 0 ? Errno.NOERRNO : f.Signal == 7 ? GoErr.SafecopyBus : GoErr.SafecopySegv;
        }
        BinaryPrimitives.WriteUInt64LittleEndian(HostMemory.Span(_mmioAddr, SizeofUint64), val);
        return Errno.NOERRNO;
    }

    /// <summary>Blocks until the counter is non-zero.</summary>
    public readonly Errno Wait() => Read(out _);

    /// <summary>Blocks until the counter is non-zero and returns it, resetting it to zero.</summary>
    public readonly Errno Read(out ulong val)
    {
        val = 0;
        Span<byte> tmp = stackalloc byte[SizeofUint64];
        Errno e = Rawfile.Rawfile.BlockingRead(_fd, tmp, out long n);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (n == 0)
        {
            return GoErr.EOF;
        }
        if (n != SizeofUint64)
        {
            throw new InvalidOperationException($"short read from eventfd: got {n} bytes, wanted {SizeofUint64}");
        }
        val = BinaryPrimitives.ReadUInt64LittleEndian(tmp);
        return Errno.NOERRNO;
    }

    /// <summary>The descriptor.</summary>
    public readonly int FD => _fd;

    /// <summary>Makes Write use memory-mapped writes to addr while ctrl allows.</summary>
    public void EnableMMIO(nint addr, IMMIOController ctrl)
    {
        _mmioAddr = addr;
        _mmioCtrl = ctrl;
    }

    /// <summary>Undoes EnableMMIO.</summary>
    public void DisableMMIO()
    {
        _mmioAddr = 0;
        _mmioCtrl = null;
    }

    /// <summary>The address set by EnableMMIO.</summary>
    public readonly nint MMIOAddr => _mmioAddr;
}
