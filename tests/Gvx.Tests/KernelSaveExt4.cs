// Ext4lite volumes of the kernelsave scenarios: the "ext4 <op>" lines of
// oracle/kernelgolden/kernel_saveext4_test.go, and the restore volume map
// of their checkpoints.
//
// Go formats each volume in the synctest bubble with crypto/rand reading
// zeros: the UUID and hash seed are zero, the volume clock is the bubble's,
// and block device ticks stay zero because the fake clock does not move
// during host I/O. The C# twin pins the same clocks. A restore opens a copy
// of the image that Go's save left (<scenario>.ext4.<n>.zz), so Go's and
// C#'s checkpoints restore onto the same volume.

using System.Globalization;
using System.IO.Compression;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

/// <summary>Runs the "ext4" lines of the kernelsave scenarios (Go kernelExt4Op).</summary>
internal static class KernelSaveExt4
{
    // Midnight UTC 2000-01-01, where synctest bubbles start.
    private const long BubbleEpoch = 946684800_000000000;

    // The number of volumes each fixture has mounted.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, StrongBox> s_vols = new();

    private sealed class StrongBox
    {
        public int Count;
    }

    private static readonly string s_dir = Path.Combine(Path.GetTempPath(), "e4-kernelsave-" + Guid.NewGuid().ToString("N"));

    static KernelSaveExt4() =>
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                Directory.Delete(s_dir, true);
            }
            catch (IOException)
            {
            }
        };

    // The flusher runs on the host clock in C#; in Go's bubble it never
    // fires during a scenario. A long interval keeps the journal sequence
    // of a C# fixture the one Go saves.
    private static void QuietFlusher() => Volatile.Write(ref E4.FlushIntervalNanos, 3600L * 1_000_000_000);

    private static Ext4Error? OpenVolume(string path, VolumeOptions opts, Func<long> nowNs, out Volume? vol)
    {
        Directory.CreateDirectory(s_dir);
        int fd = Gvx.Interop.Posix.Open(System.Text.Encoding.UTF8.GetBytes(path + "\0"), 0x80042 /* O_RDWR|O_CREAT|O_CLOEXEC */, 0x180);
        Assert.True(fd >= 0, $"open {path}: {fd}");
        E4.ThreadRandRead = static b => b.Clear();
        try
        {
            return Volume.Open(new SafeFileHandle(fd, true), opts, out vol, () =>
            {
                long ns = nowNs();
                return new Tstamp(ns / 1_000_000_000, (uint)(ns % 1_000_000_000));
            }, static () => 0);
        }
        finally
        {
            E4.ThreadRandRead = null;
        }
    }

    /// <summary>Runs one ext4 operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> ext4 " + line);
        if (line != "mount")
        {
            throw new InvalidOperationException($"unknown ext4 op {line}");
        }
        QuietFlusher();
        KernelSaveFs.RegisterType(f, E4.Name);
        StrongBox box = s_vols.GetOrCreateValue(f);
        int n = box.Count++;
        string path = Path.Combine(s_dir, $"{Guid.NewGuid():N}-ext4vol{n}.img");
        Ext4Error? err = OpenVolume(path, new VolumeOptions { MaxBytes = 16 << 20 }, () => BubbleEpoch + (f.Sched?.Now ?? 0), out Volume? vol);
        Assert.Null(err);
        string output = "";
        f.Run(1, t =>
        {
            var opts = new MountOptions
            {
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    InternalData = new InternalFilesystemOptions { Volume = vol, UniqueID = "ext4vol" + n.ToString(CultureInfo.InvariantCulture) },
                },
            };
            Errors.Errno merr = f.K.VFS().MountDisconnected(t, t.Credentials(), "", E4.Name, opts, out Mount? mnt);
            output = merr != Errors.Errno.NOERRNO
                ? (-(long)Gvx.Sentry.Kernel.Task.ExtractErrno(merr)).ToString(CultureInfo.InvariantCulture)
                : KernelSaveFs.AddMount(f, mnt!).ToString(CultureInfo.InvariantCulture);
        });
        f.Out.Add("= " + output);
    }

    /// <summary>
    /// Stops the clocks of the fixture's disks before a save, as Go's
    /// bubble clock stands still during host I/O. A restore binds the saved
    /// counters to the process clock (Go: Stats.SetClock(nil)).
    /// </summary>
    public static void FreezeDiskClocks(KernelTestFixture f)
    {
        foreach (Gvx.Sentry.Blockdev.Device d in Gvx.Sentry.Blockdev.Blockdev.Of(f.K.VFS()).Devices())
        {
            d.Stats?.SetClock(static () => 0);
        }
    }

    /// <summary>
    /// Returns ctx with the restore volume map of the script's volumes, each
    /// a copy of the image of Go's save (Go kernelExt4RestoreContext).
    /// </summary>
    public static IContext RestoreContext(string name, string[]? script, IContext ctx)
    {
        int count = script?.Count(l => l == "ext4 mount") ?? 0;
        if (count == 0)
        {
            return ctx;
        }
        QuietFlusher();
        var mounts = new List<RestoreVolumeMount>();
        for (int i = 0; i < count; i++)
        {
            string path = Path.Combine(s_dir, $"{Guid.NewGuid():N}-restore{i}.img");
            Directory.CreateDirectory(s_dir);
            using (var z = new ZLibStream(new MemoryStream(Golden.Bytes("kernelsave", $"{name}.ext4.{i}.zz")), CompressionMode.Decompress))
            using (FileStream o = File.Create(path))
            {
                z.CopyTo(o);
            }
            Ext4Error? err = OpenVolume(path, new VolumeOptions { DeferOrphanCleanup = true }, static () => BubbleEpoch, out Volume? vol);
            Assert.Null(err);
            mounts.Add(new RestoreVolumeMount("ext4vol" + i.ToString(CultureInfo.InvariantCulture), vol));
        }
        Assert.Null(E4.BuildRestoreVolumeMap(mounts, out Dictionary<string, Volume>? vmap));
        return E4.WithRestoreVolumeMap(ctx, vmap!);
    }
}
