// Replays tests/golden/gvxsdk/volumes.txt, which oracle/gvxsdkgolden
// (volumes_golden_test.go) writes from the real pkg/gvx: the named volume
// store, the ephemeral volume directory and image files, the lockdown
// profile names, the system information of explicit stores, and the seccomp
// rules that ext4lite volumes add.

using System.Text;
using Gvx.Interop;
using Gvx.Sdk;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Microsoft.Win32.SafeHandles;
using Xunit;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;

namespace Gvx.Tests;

public sealed class GvxSdkVolumeGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void VolumesGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64, "the ext4lite storage backend is Linux only, and the golden holds linux/amd64 system call numbers");
        string tmp = Path.Combine(Path.GetTempPath(), "sdk2-vol-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmp);
        try
        {
            Run(tmp, out string got);
            string[] want = Golden.Lines("gvxsdk", "volumes.txt");
            string[] lines = got.TrimEnd('\n').Split('\n');
            for (int i = 0; i < Math.Min(want.Length, lines.Length); i++)
            {
                Assert.Equal(want[i], lines[i]);
            }
            Assert.Equal(want.Length, lines.Length);
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static void Run(string tmp, out string result)
    {
        var b = new StringBuilder();
        string Norm(string s) => s.Replace(tmp, "$T", StringComparison.Ordinal);
        string ErrText(Exception? e) => e is null
            ? "ok"
            : $"{Norm(e.Message)} notfound={B(GvxErrors.Is(e, GvxErrors.ErrVolumeNotFound))} inuse={B(GvxErrors.Is(e, GvxErrors.ErrVolumeInUse))} invalid={B(GvxErrors.Is(e, GvxErrors.ErrInvalidConfig))}";
        string Info(VolumeInfo v) =>
            $"name={v.Name} driver={v.Driver} mountpoint={Norm(v.Mountpoint)} size={v.SizeBytes} alloc={(v.AllocatedBytes > 0 ? "positive" : "zero")} inuse={B(v.InUse)} lock={Q(v.LockMode)}";
        void Line(string op, Func<VolumeInfo> f)
        {
            try
            {
                string text = Info(f());
                b.Append($"{op}: {text}\n");
            }
            catch (GvxException e)
            {
                b.Append($"{op}: {ErrText(e)}\n");
            }
        }
        string Do(Action a)
        {
            try
            {
                a();
                return "ok";
            }
            catch (GvxException e)
            {
                return ErrText(e);
            }
        }
        void List(string op, VolumeStore s)
        {
            List<VolumeInfo>? vols;
            try
            {
                vols = s.List();
            }
            catch (GvxException e)
            {
                b.Append($"{op}: {ErrText(e)}\n");
                return;
            }
            b.Append($"{op}: nil={B(vols is null)} count={vols?.Count ?? 0}\n");
            foreach (VolumeInfo v in vols ?? [])
            {
                b.Append($"  {Info(v)}\n");
            }
        }
        void Usage(string op, VolumeStore s)
        {
            VolumeDiskUsage du = s.DiskUsage();
            b.Append($"{op}: total={du.Total} active={du.Active} bytes-positive={B(du.TotalBytes > 0)} reclaimable-positive={B(du.ReclaimableBytes > 0)}\n");
        }
        static string Names(List<string>? l) => "[" + string.Join(' ', l ?? []) + "]";

        foreach (bool hostDirs in (bool[])[false, true])
        {
            b.Append($"embedder volumes hostdirs={B(hostDirs)}\n{GvxSdk.EmbedderRules(new Config { NetworkMode = NetworkMode.None }, hostDirs, true)}\n");
        }

        foreach (VolumeStore st in (VolumeStore[])[
            new(VolumeDir: Path.Combine(tmp, "vols")),
            new(VolumeDir: "  " + Path.Combine(tmp, "vols") + " "),
            new(OCICacheDir: Path.Combine(tmp, "cache")),
            new(OCICacheDir: Path.Combine(tmp, "cache"), VolumeDir: Path.Combine(tmp, "explicit"))])
        {
            b.Append($"dir {Q(Norm(st.OCICacheDir))} {Q(Norm(st.VolumeDir))}: {Norm(st.Dir())} ok\n");
        }

        var s = new VolumeStore(VolumeDir: Path.Combine(tmp, "vols"));
        string vols = Path.Combine(tmp, "vols");
        List("list missing", s);
        Usage("usage missing", s);
        Line("create alpha", () => s.Create("alpha", ""));
        Line("create alpha again", () => s.Create(" alpha ", MountDriver.Ext4lite));
        Line("create beta", () => s.Create("beta", MountDriver.Hostfs));
        File.WriteAllBytes(Path.Combine(vols, "beta", "a.bin"), new byte[100]);
        Directory.CreateDirectory(Path.Combine(vols, "beta", "sub"));
        File.WriteAllBytes(Path.Combine(vols, "beta", "sub", "b.bin"), new byte[50]);
        File.CreateSymbolicLink(Path.Combine(vols, "beta", "link"), "a.bin");
        Line("inspect beta", () => s.Inspect("beta"));
        Line("create alpha hostfs", () => s.Create("alpha", MountDriver.Hostfs));
        Line("create beta ext4lite", () => s.Create("beta", MountDriver.Ext4lite));
        Line("create bad name", () => s.Create("bad name!", ""));
        Line("create bogus driver", () => s.Create("delta", "bogus"));
        Directory.CreateDirectory(Path.Combine(vols, "gamma.ext4"));
        Line("create gamma over a directory", () => s.Create("gamma", ""));
        VolumeInfo rv = s.Create("", "");
        b.Append($"create random: len={rv.Name.Length} hex={B(rv.Name.Trim("0123456789abcdef".ToCharArray()).Length == 0)} driver={rv.Driver}\n");
        s.Remove(rv.Name);
        File.WriteAllBytes(Path.Combine(vols, "skip me.ext4"), []);
        List("list", s);
        Line("inspect missing", () => s.Inspect("missing"));
        Line("inspect bad name", () => s.Inspect("bad/name"));
        Usage("usage", s);

        foreach (bool ro in (bool[])[false, true])
        {
            using var f = new FileStream(Path.Combine(vols, "alpha.ext4"), FileMode.Open, ro ? FileAccess.Read : FileAccess.ReadWrite);
            SafeFileHandle h = new(Posix.Dup((int)f.SafeFileHandle.DangerousGetHandle()), ownsHandle: true);
            Assert.Null(Ext4Volume.Open(h, new VolumeOptions { ReadOnly = ro }, out Ext4Volume? vol));
            b.Append($"held read-only={B(ro)}\n");
            Line("  inspect alpha", () => s.Inspect("alpha"));
            string rerr = Do(() => s.Remove("alpha"));
            b.Append($"  remove alpha: {rerr}\n");
            Line("  compact alpha", () => s.Compact("alpha"));
            Usage("  usage", s);
            VolumePruneReport rep;
            string perr = "ok";
            try
            {
                rep = s.Prune();
            }
            catch (VolumePruneException e)
            {
                rep = e.Report;
                perr = ErrText(e);
            }
            b.Append($"  prune: deleted={Names(rep.Deleted)} reclaimed-positive={B(rep.SpaceReclaimed > 0)} {perr}\n");
            Assert.Null(vol!.Close());
        }
        List("list after prune", s);
        Line("create alpha after prune", () => s.Create("alpha", ""));
        Line("compact alpha", () => s.Compact("alpha"));
        s.Create("beta", MountDriver.Hostfs);
        Line("compact beta", () => s.Compact("beta"));
        Line("compact missing", () => s.Compact("missing"));
        b.Append($"remove alpha: {Do(() => s.Remove("alpha"))}\n");
        Line("inspect alpha", () => s.Inspect("alpha"));
        b.Append($"remove alpha again: {Do(() => s.Remove("alpha"))}\n");
        b.Append($"remove beta: {Do(() => s.Remove("beta"))}\n");
        List("list end", s);

        string cache = Path.Combine(tmp, "cache");
        Line("CreateVolume", () => GvxSdk.CreateVolume(cache, "omega", ""));
        b.Append($"VolumeDir: {Norm(GvxSdk.VolumeDir(cache))} ok\n");
        b.Append($"ListVolumes: {GvxSdk.ListVolumes(cache)?.Count ?? 0} ok\n");
        Line("InspectVolume", () => GvxSdk.InspectVolume(cache, "omega"));
        Line("CompactVolume", () => GvxSdk.CompactVolume(cache, "omega"));
        VolumeDiskUsage du = GvxSdk.ComputeVolumeDiskUsage(cache);
        b.Append($"ComputeVolumeDiskUsage: total={du.Total} active={du.Active} ok\n");
        b.Append($"PruneVolumes: {Names(GvxSdk.PruneVolumes(cache).Deleted)} ok\n");
        b.Append($"RemoveVolume: {Do(() => GvxSdk.RemoveVolume(cache, "omega"))}\n");

        foreach (Config c in (Config[])[
            new Config { VolumeDir = Path.Combine(tmp, "vols") },
            new Config { OCICacheDir = Path.Combine(tmp, "cache") },
            new Config { OCICacheDir = Path.Combine(tmp, "cache"), VolumeDir = " " + Path.Combine(tmp, "v2") }])
        {
            b.Append($"ephemeral root {Q(Norm(c.OCICacheDir))} {Q(Norm(c.VolumeDir))}: {Norm(c.EphemeralVolumeRoot())} ok\n");
        }
        string envDir = Path.Combine(tmp, "envdir");
        var host = new HostEnv { Getenv = k => k == GvxSdk.VolumeDirEnv ? envDir : "" };
        b.Append($"ephemeral root env: {Norm(new Config().EphemeralVolumeRoot(host))} ok\n");
        foreach (string n in (string[])["ephemeral-", "ephemeral-.ext4.staging", "ephemeral-x.ext4.staging", "ephemeral-x.ext4", "x-ephemeral-y.ext4.staging"])
        {
            b.Append($"staging name {Q(n)}: {B(GvxSdk.IsEphemeralStagingName(n))}\n");
        }
        static string Entries(string d) => string.Join(',', Directory.EnumerateFileSystemEntries(d).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        foreach (bool fallback in (bool[])[false, true])
        {
            string ed = Path.Combine(tmp, $"eph-{B(fallback)}");
            if (fallback)
            {
                Directory.CreateDirectory(ed);
                File.WriteAllText(Path.Combine(ed, "ephemeral-00112233445566778899aabbccddeeff.ext4.staging"), "stale");
                File.WriteAllBytes(Path.Combine(ed, "ephemeral-keep.txt"), []);
            }
            GvxSdk.ForceEphemeralStagingFallback = fallback;
            SafeFileHandle fh;
            try
            {
                fh = GvxSdk.OpenEphemeralVolumeFile(ed);
            }
            finally
            {
                GvxSdk.ForceEphemeralStagingFallback = false;
            }
            long size = RandomAccess.GetLength(fh);
            Ext4Error? verr = Ext4Volume.Open(fh, new VolumeOptions { MaxBytes = 32 << 20 }, out Ext4Volume? vol);
            b.Append($"ephemeral file fallback={B(fallback)}: size={size} entries={Entries(ed)} open={(verr is null ? "ok" : verr.Message)}\n");
            if (verr is null)
            {
                Ext4Error? cerr = vol!.Close();
                b.Append($"  max={vol.MaxBytes()} close={(cerr is null ? "ok" : cerr.Message)} entries={Entries(ed)}\n");
            }
        }

        foreach (string goos in (string[])["windows", "darwin", "linux", "android", "freebsd"])
        {
            b.Append($"lockdown profile {goos}: {GvxSdk.HostLockdownProfileName(goos)}\n");
        }

        SystemInfo si = GvxSdk.ProbeSystemInfoWithOptions(new SystemInfoOptions(CacheDir: Path.Combine(tmp, "cache"), VolumeDir: Path.Combine(tmp, "vols")), static i => i.DefaultBackend = "unavailable");
        b.Append($"system info: os={si.OS} lockdown={si.HostLockdown} cache={Norm(si.LayerCacheDir)} volumes-dir={Norm(si.VolumeDir)} images={si.Images} volumes={si.Volumes} default-set={B(si.DefaultBackend.Length != 0)}\n");
        result = b.ToString();
    }
}
