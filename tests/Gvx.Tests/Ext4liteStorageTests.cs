// Tests of the Linux storage backend of ext4lite (storage.go,
// storage_unix.go, storage_linux.go) on real host files, following the
// cases of storage_test.go and storage_unix_test.go.

using Gvx.Sentry.Fsimpl.Ext4lite;
using Microsoft.Win32.SafeHandles;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

[Collection(Ext4liteCollection.Name)]
public sealed class Ext4liteStorageTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "e4-storage-" + Guid.NewGuid().ToString("N"));

    public Ext4liteStorageTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    // open(2) directly: .NET's FileStream opens take their own flock.
    private SafeFileHandle OpenRW(string name)
    {
        int fd = Gvx.Interop.Posix.Open(System.Text.Encoding.UTF8.GetBytes(Path.Combine(_dir, name) + "\0"), 0x80042 /* O_RDWR|O_CREAT|O_CLOEXEC */, 0x180);
        Assert.True(fd >= 0, $"open: {fd}");
        return new SafeFileHandle(fd, true);
    }

    [Fact]
    public void LocksExcludeSecondWriterAndAllowReaders()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the Linux storage backend");
        string path = Path.Combine(_dir, "v.ext4");
        Assert.Null(OsHostFile.OpenMode(OpenRW("v.ext4"), false, out IHostFile? w));
        Assert.Null(E4.ValidateMaxBytes(0));
        Assert.Null(Volume.ProbeVolumeLock(path, out VolumeLockMode mode));
        Assert.Equal(VolumeLockMode.Exclusive, mode);
        using (SafeFileHandle f2 = OpenRW("v.ext4"))
        {
            Ext4Error? err = OsHostFile.OpenMode(f2, false, out _);
            Assert.True(err is not null && err.Is(E4.ErrVolumeInUse));
        }
        using (SafeFileHandle f3 = OpenRW("v.ext4"))
        {
            Ext4Error? err = OsHostFile.OpenMode(f3, true, out _);
            Assert.True(err is not null && err.Is(E4.ErrVolumeInUse));
        }
        Assert.NotNull(Volume.RemoveVolumeFile(path));
        Assert.Null(w!.Close());
        Assert.Null(Volume.ProbeVolumeLock(path, out mode));
        Assert.Equal(VolumeLockMode.None, mode);
        Assert.Null(OsHostFile.OpenMode(OpenRW("v.ext4"), true, out IHostFile? r1));
        Assert.Null(OsHostFile.OpenMode(OpenRW("v.ext4"), true, out IHostFile? r2));
        Assert.Null(Volume.ProbeVolumeLock(path, out mode));
        Assert.Equal(VolumeLockMode.Shared, mode);
        Assert.Null(r1!.Close());
        Assert.Null(r2!.Close());
        Assert.Null(Volume.RemoveVolumeFile(path));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void NativeTierGrowsPunchesAndZeroFills()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the Linux storage backend");
        Assert.Null(OsHostFile.OpenMode(OpenRW("g.ext4"), false, out IHostFile? hf));
        Assert.Equal(StorageTier.Native, hf!.Tier());
        Assert.Null(hf.EnsureSize(E4.GroupBytes));
        Assert.Null(hf.Size(out long size));
        Assert.Equal(E4.GroupBytes, size);
        byte[] data = new byte[3 * E4.BlockSize];
        data.AsSpan().Fill(0x5A);
        Assert.Null(hf.WriteAt(data, 0, out int n));
        Assert.Equal(data.Length, n);
        Assert.Null(hf.PunchHole(E4.BlockSize, E4.BlockSize));
        byte[] back = new byte[data.Length];
        Assert.Null(hf.ReadAt(back, 0, out n));
        Assert.Equal(back.Length, n);
        Assert.Equal(0x5A, back[0]);
        Assert.Equal(0, back[E4.BlockSize]);
        Assert.Equal(0x5A, back[2 * E4.BlockSize]);
        // A read past the end of the file reads zeros and succeeds.
        Assert.Null(hf.ReadAt(back, E4.GroupBytes - E4.BlockSize, out n));
        Assert.Equal(back.Length, n);
        Assert.Null(hf.EnsureRange(E4.BlockSize, E4.BlockSize));
        Assert.Null(hf.AvailBytes(out ulong avail));
        Assert.True(avail > 0);
        Assert.Null(hf.Truncate(E4.BlockSize));
        Assert.Null(hf.Size(out size));
        Assert.Equal(E4.BlockSize, size);
        Assert.Null(hf.Close());
        Assert.Null(hf.Close());
    }

    [Fact]
    public void VolumeFormatsReopensAndValidatesTheSizeLimit()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the Linux storage backend");
        Assert.NotNull(E4.ValidateMaxBytes(1));
        Assert.Equal("ext4lite: volume size limit must be a multiple of 16 MiB between 16 MiB and 64 TiB: got 1 bytes", E4.ValidateMaxBytes(1));
        Assert.Null(E4.ValidateMaxBytes(E4.MinVolumeBytes * 3));
        Assert.Null(Volume.Open(OpenRW("f.ext4"), new VolumeOptions { MaxBytes = E4.MinVolumeBytes }, out Volume? vol));
        Assert.Equal(E4.MinVolumeBytes, vol!.MaxBytes());
        Assert.Null(vol.Sync());
        Assert.NotEmpty(vol.AllocatedBlocks());
        Assert.Null(vol.Close());
        Assert.Equal(E4.GroupBytes, new FileInfo(Path.Combine(_dir, "f.ext4")).Length);
        Assert.Null(Volume.Open(OpenRW("f.ext4"), new VolumeOptions { ReadOnly = true }, out vol));
        Assert.Null(vol!.Close());
    }
}
