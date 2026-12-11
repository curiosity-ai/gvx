// Replays the ext4lite host golden (oracle/hostgolden/ext4lite.go running
// oracle/ext4litehostshadow/driver.go over the package with its build
// constraints kept) on the same machine: the storage layer of this host
// (Linux, macOS, or Windows) on a temporary volume file. Errors compare as
// classes, because host error texts name the volume path.

using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Microsoft.Win32.SafeHandles;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

[Collection(Ext4liteCollection.Name)]
public sealed class Ext4liteHostStorageTests
{
    private const long MiB = 1 << 20;

    private static string Err(Ext4Error? err)
    {
        if (err is null)
        {
            return "nil";
        }
        if (err.Is(E4.ErrVolumeInUse))
        {
            return "inuse";
        }
        return err.FindHost() == Errno.ENOENT ? "notexist" : "other";
    }

    // os.OpenFile(path, O_RDWR|O_CREATE, 0600). On Unix, open(2) directly:
    // .NET's FileStream opens take their own flock.
    private static SafeFileHandle Open(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return File.OpenHandle(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
        }
        int flags = OperatingSystem.IsMacOS() ? 0x2 | 0x200 | 0x1000000 : 0x80042;
        int fd = Gvx.Interop.Posix.Open(System.Text.Encoding.UTF8.GetBytes(path + "\0"), flags, 0x180);
        Assert.True(fd >= 0, $"open: {fd}");
        return new SafeFileHandle(fd, true);
    }

    private static string Size(IHostFile h)
    {
        Ext4Error? err = h.Size(out long n);
        return $"{n} {Err(err)}";
    }

    private static string Tier(IHostFile h) => E4.TierString(h.Tier());

    private static string B(bool v) => v ? "true" : "false";

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void MatchesGoOnThisHost()
    {
        string[] want = HostGolden.Lines("ext4lite");
        var got = new List<string>();
        string dir = Path.Combine(Path.GetTempPath(), "e4-host-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Run(Path.Combine(dir, "volume.ext4"), got);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
        Assert.Equal(want, got);
    }

    private static void Run(string path, List<string> w)
    {
        Ext4Error? err = OsHostFile.OpenMode(Open(path), false, out IHostFile? h);
        w.Add($"open {Err(err)} tier={Tier(h!)}");
        SafeFileHandle f2 = Open(path);
        w.Add($"second-writer {Err(OsHostFile.OpenMode(f2, false, out _))}");
        w.Add($"second-reader {Err(OsHostFile.OpenMode(f2, true, out _))}");
        f2.Dispose();
        err = Volume.ProbeVolumeLock(path, out VolumeLockMode mode);
        w.Add($"probe-locked {(int)mode} {Err(err)}");
        w.Add($"remove-locked {Err(Volume.RemoveVolumeFile(path))}");

        err = h!.EnsureSize(16 * MiB);
        w.Add($"ensure-16m {Err(err)} tier={Tier(h)} size={Size(h)}");
        byte[] data = new byte[3 * E4.BlockSize];
        data.AsSpan().Fill(0x5A);
        err = h.WriteAt(data, 0, out int n);
        w.Add($"write {n} {Err(err)}");
        var pi = (IPunchInfo)h;
        w.Add($"granularity {pi.PunchGranularity()} disabled={B(pi.PunchDisabled())}");
        err = h.PunchHole(E4.BlockSize, E4.BlockSize);
        w.Add($"punch-block {Err(err)} disabled={B(pi.PunchDisabled())}");
        long g = pi.PunchGranularity();
        err = h.PunchHole(4 * g, 2 * g);
        w.Add($"punch-granule {Err(err)} disabled={B(pi.PunchDisabled())}");
        byte[] back = new byte[6 * g];
        err = h.ReadAt(back, 0, out n);
        w.Add($"read {n} {Err(err)} {back[0]:x} {back[E4.BlockSize]:x} {back[2 * E4.BlockSize]:x} {back[3 * E4.BlockSize]:x} {back[4 * g]:x}");
        err = h.ReadAt(back.AsSpan(0, 3 * E4.BlockSize), 16 * MiB - E4.BlockSize, out n);
        w.Add($"read-past-end {n} {Err(err)} {back[2 * E4.BlockSize]:x}");
        err = h.EnsureRange(4 * g, 2 * g);
        w.Add($"ensure-range {Err(err)} tier={Tier(h)} size={Size(h)}");
        err = h.EnsureRange(16 * MiB, MiB);
        w.Add($"ensure-range-grow {Err(err)} tier={Tier(h)} size={Size(h)}");
        err = h.AvailBytes(out ulong avail);
        w.Add($"avail {B(avail > 0)} {Err(err)}");
        err = h.EnsureSize(MiB);
        w.Add($"ensure-smaller {Err(err)} size={Size(h)}");
        err = h.Truncate(E4.BlockSize);
        w.Add($"truncate {Err(err)} size={Size(h)}");
        err = h.EnsureSize(5 * MiB + 1);
        w.Add($"ensure-odd {Err(err)} size={Size(h)}");
        w.Add($"sync {Err(h.Sync())}");
        Ext4Error? c1 = h.Close();
        w.Add($"close {Err(c1)} {Err(h.Close())}");

        err = Volume.ProbeVolumeLock(path, out mode);
        w.Add($"probe-free {(int)mode} {Err(err)}");
        Ext4Error? e1 = OsHostFile.OpenMode(Open(path), true, out IHostFile? r1);
        Ext4Error? e2 = OsHostFile.OpenMode(Open(path), true, out IHostFile? r2);
        w.Add($"readers {Err(e1)} {Err(e2)}");
        SafeFileHandle f3 = Open(path);
        w.Add($"writer-vs-readers {Err(OsHostFile.OpenMode(f3, false, out _))}");
        f3.Dispose();
        err = Volume.ProbeVolumeLock(path, out mode);
        w.Add($"probe-shared {(int)mode} {Err(err)}");
        c1 = r1!.Close();
        w.Add($"close-readers {Err(c1)} {Err(r2!.Close())}");
        w.Add($"remove {Err(Volume.RemoveVolumeFile(path))}");
        w.Add($"exists {B(File.Exists(path))}");
        w.Add($"remove-missing {Err(Volume.RemoveVolumeFile(path))}");
        w.Add($"probe-missing {Err(Volume.ProbeVolumeLock(path, out _))}");

        err = OsHostFile.OpenForTier(Open(path), StorageTier.Fallback, out IHostFile? fb);
        w.Add($"fallback {Err(err)} tier={Tier(fb!)}");
        err = fb!.EnsureSize(1);
        w.Add($"fallback-ensure {Err(err)} size={Size(fb)}");
        err = fb.PunchHole(0, E4.BlockSize);
        w.Add($"fallback-punch {Err(err)} disabled={B(((IPunchInfo)fb).PunchDisabled())}");
        err = fb.EnsureRange(4 * MiB, E4.BlockSize);
        w.Add($"fallback-range {Err(err)} size={Size(fb)}");
        w.Add($"fallback-close {Err(fb.Close())}");
        w.Add($"remove-again {Err(Volume.RemoveVolumeFile(path))}");
    }
}
