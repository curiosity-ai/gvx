// Port of pkg/gvx/shm/import_linux.go, import_darwin.go, and
// import_windows.go.
//
// Go picks one file per GOOS at build time. The port holds all three and
// picks by ShmHost, so tests on Linux replay the Darwin and Windows logic
// against the oracle's shadow builds of those files.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Shm;

/// <summary>The host shared-memory view owned by one ImportedRegion (Go: backingView).</summary>
internal interface IBackingView
{
    /// <summary>The address of the view, or 0 when it is empty.</summary>
    nint Base { get; }

    /// <summary>The length of the view in bytes.</summary>
    ulong Length { get; }

    /// <summary>The descriptor of the view, or -1.</summary>
    long Fd { get; }

    /// <summary>The view as a span.</summary>
    Span<byte> Bytes();

    /// <summary>Unmaps the view and closes its descriptor. Errors are dropped, as Go's callers drop them.</summary>
    void Unmap();
}

/// <summary>The per-host backing functions (Go: statBackingFD and mapBackingFD).</summary>
internal static class ShmBacking
{
    private const int ProtRead = 0x1;
    private const int ProtWrite = 0x2;
    private const int MapShared = 0x1;
    private const int LinuxFSealShrink = 0x2;

    /// <summary>The host size of fd. Throws ShmException.</summary>
    public static ulong Stat(ShmHost host, long fd)
    {
        if (host == ShmHost.Windows)
        {
            throw new ShmException(ShmError.UnsupportedBackend, $"{Shm.ErrUnsupportedBackend}: windows section import arrives with the first Windows extension producer");
        }
        if (fd < 0)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: negative fd {Shm.Dec(fd)}");
        }
        long size = FstatSize(fd);
        if (size <= 0)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: backing size {Shm.Dec(size)}");
        }
        return (ulong)size;
    }

    /// <summary>Maps [offset, offset+size) of fd. Throws ShmException.</summary>
    public static IBackingView Map(ShmHost host, string platformName, long fd, ulong offset, ulong size, bool writable)
    {
        switch (host)
        {
            case ShmHost.Windows:
                throw new ShmException(ShmError.UnsupportedBackend, $"{Shm.ErrUnsupportedBackend}: windows section import for {GoText.Quote(platformName)} arrives with the first Windows extension producer");
            case ShmHost.Darwin:
                if (platformName != "" && platformName != "hvf")
                {
                    throw new ShmException(ShmError.UnsupportedBackend, $"{Shm.ErrUnsupportedBackend}: darwin only supports hvf, got {GoText.Quote(platformName)}");
                }
                break;
            default:
                if (platformName != "" && platformName != "systrap" && platformName != "kvm")
                {
                    throw new ShmException(ShmError.UnsupportedBackend, $"{Shm.ErrUnsupportedBackend}: linux only supports systrap and kvm, got {GoText.Quote(platformName)}");
                }
                break;
        }
        if (fd < 0)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: negative fd {Shm.Dec(fd)}");
        }
        int hfd = (int)fd;
        if (host == ShmHost.Linux)
        {
            int seals = Posix.Fcntl(hfd, Linux.F_GET_SEALS, 0);
            if (seals < 0 || (seals & LinuxFSealShrink) == 0)
            {
                string err = seals < 0 ? HostErrno.FromHost(-seals).HostMessage() : "<nil>";
                long shown = seals < 0 ? -1 : seals;
                string hex = shown < 0 ? "-0x" + (-shown).ToString("x", System.Globalization.CultureInfo.InvariantCulture) : Shm.Hex((ulong)shown);
                throw new ShmException(ShmError.UnsealedMemory, $"{Shm.ErrUnsealedMemory}: seals={hex} err={err}");
            }
        }
        long st = FstatSize(fd);
        if (st < 0 || (ulong)st < offset + size)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: backing size {Shm.Dec(st)} smaller than requested end {Shm.Dec(offset + size)}");
        }
        int mapFD = hfd;
        if (host == ShmHost.Linux)
        {
            mapFD = Posix.Fcntl(hfd, Linux.F_DUPFD_CLOEXEC, 0);
            if (mapFD < 0)
            {
                throw HostError($"shm: dup fd {Shm.Dec(fd)}", mapFD);
            }
        }
        int prot = writable ? ProtRead | ProtWrite : ProtRead;
        long addr = Posix.Mmap(0, size, prot, MapShared, mapFD, (long)offset);
        if (addr < 0)
        {
            if (host == ShmHost.Linux)
            {
                Posix.Close(mapFD);
            }
            throw HostError($"shm: mmap fd {Shm.Dec(fd)}", (int)addr);
        }
        return new MappedView((nint)addr, size, host == ShmHost.Linux ? mapFD : -1);
    }

    // fstat's st_size. Throws ShmException for a failed call.
    private static long FstatSize(long fd)
    {
        int r = Posix.FstatSize((int)fd, out long size);
        if (r < 0)
        {
            throw HostError($"shm: fstat fd {Shm.Dec(fd)}", r);
        }
        return size;
    }

    private static ShmException HostError(string what, int negErrno)
    {
        Errno e = HostErrno.FromHost(-negErrno);
        return new ShmException(ShmError.Other, what + ": " + e.HostMessage(), e);
    }

    /// <summary>An mmap view (Go: linuxBacking and darwinBacking).</summary>
    private sealed class MappedView(nint addr, ulong length, int fd) : IBackingView
    {
        private nint _addr = addr;
        private ulong _length = length;
        private int _fd = fd;

        public nint Base => _addr;

        public ulong Length => _length;

        public long Fd => _fd;

        public Span<byte> Bytes() => _length == 0 ? default : HostMemory.Span(_addr, checked((int)_length));

        public void Unmap()
        {
            if (_length > 0)
            {
                Posix.Munmap(_addr, _length);
                _addr = 0;
                _length = 0;
            }
            if (_fd >= 0)
            {
                Posix.Close(_fd);
                _fd = -1;
            }
        }
    }
}
