// Port of pkg/pinring (pinring.go, pinring_unsafe.go): asynchronous release
// of host descriptors that are expensive to close, such as AF_PACKET sockets
// and KVM VM descriptors. A disabled io_uring holds them in its fixed-file
// table, and the kernel releases them in a kernel thread when the ring goes.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx;

/// <summary>
/// Collects host descriptors to pin into a donated io_uring (PinRing). A
/// ring with FD below 3, or a null ring, pins nothing.
/// </summary>
public sealed class PinRing
{
    // io_uring_setup and io_uring_register have the same numbers on amd64 and arm64.
    private const long SysIoUringSetup = 425;
    private const long SysIoUringRegister = 427;
    private const uint IoringSetupRDisabled = 64;
    private const ulong IoringRegisterFiles = 2;
    private const int IoUringParamsSize = 120;

    private readonly Lock _mu = new();
    private readonly List<int> _fds = [];
    private bool _finalized;

    /// <summary>The donated ring's descriptor number.</summary>
    public long FD { get; set; }

    internal void AddLocked(int dup)
    {
        lock (_mu)
        {
            if (_finalized)
            {
                throw new InvalidOperationException("tried to pin an FD to PinRing after finalization");
            }
            _fds.Add(dup);
        }
    }

    internal Exception? FinalizeLocked()
    {
        lock (_mu)
        {
            if (_finalized)
            {
                return null;
            }
            _finalized = true;
            Log.Debugf($"Pin ring: finalizing with {_fds.Count} FDs (ring at FD {FD})");
            try
            {
                if (_fds.Count == 0)
                {
                    return null;
                }
                Exception? err = RegisterFiles((int)FD, _fds);
                foreach (int fd in _fds)
                {
                    Posix.Close(fd);
                }
                return err;
            }
            finally
            {
                Posix.Close((int)FD);
            }
        }
    }

    /// <summary>
    /// Returns a new ring for donation, created with IORING_SETUP_R_DISABLED
    /// and never enabled (NewDisabledIOURing). Only its file table is used.
    /// </summary>
    public static Exception? NewDisabledIOURing(out FD? ring)
    {
        Span<byte> parameters = stackalloc byte[IoUringParamsSize];
        parameters.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(parameters[8..], IoringSetupRDisabled);
        long r = Posix.SyscallPtr2(SysIoUringSetup, 1, parameters, 0);
        if (r < 0)
        {
            ring = null;
            Errno e = HostErrno.FromResult(r);
            return new Exception($"io_uring_setup: {e.Message()}", new LinuxErrorException(e));
        }
        ring = Gvx.Fd.FD.New(r);
        return null;
    }

    // Pins fds into ring's fixed-file table. Runs once per ring.
    private static Exception? RegisterFiles(int ring, List<int> fds)
    {
        Span<byte> table = new byte[fds.Count * 4];
        for (int i = 0; i < fds.Count; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(table[(i * 4)..], fds[i]);
        }
        long r = Posix.SyscallPtr3(SysIoUringRegister, (ulong)ring, IoringRegisterFiles, table, (ulong)fds.Count);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            return new Exception($"io_uring_register(IORING_REGISTER_FILES): {e.Message()}", new LinuxErrorException(e));
        }
        return null;
    }
}

/// <summary>The nil-safe methods of PinRing.</summary>
public static class PinRingExtensions
{
    /// <summary>Reports whether there is a ring to pin into. Descriptors 0 to 2 are never rings.</summary>
    public static bool Exists(this PinRing? r) => r is not null && r.FD >= 3;

    /// <summary>Records a duplicate of host fd for pinning. Does nothing without a ring.</summary>
    public static void Add(this PinRing? r, int fd)
    {
        if (!r.Exists())
        {
            return;
        }
        // F_DUPFD_CLOEXEC: Linux 1030, macOS 67.
        int dup = Posix.Fcntl(fd, OperatingSystem.IsMacOS() ? 67 : 1030, 0);
        if (dup < 0)
        {
            Log.Warningf($"PERF: Pin ring: cannot dup FD {fd}, not pinning it: {HostErrno.FromResult(dup).Message()}");
            return;
        }
        r!.AddLocked(dup);
    }

    /// <summary>Pins the added descriptors into the ring and closes it (Go: Finalize). Does nothing without a ring.</summary>
    public static Exception? FinalizeRing(this PinRing? r) => r.Exists() ? r!.FinalizeLocked() : null;
}
