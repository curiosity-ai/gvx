// Replays tests/golden/shimutils/utils.txt, written by the shadow build of
// pkg/shim/v1/utils (oracle/golden_shimutils.go, oracle/shimutilsshadow).
// The cases and fixtures here mirror the emitter's one for one.

using System.Text;
using Gvx.Errors;
using Gvx.Runsc;
using Gvx.Shim.V1.Utils;
using Gvx.Specs;
using ShimCleanup = Gvx.Shim.V1.Utils.Cleanup;
using UtilsPkg = Gvx.Shim.V1.Utils.Utils;

namespace Gvx.Tests;

[Collection(ShimUtilsCollection.Name)]
public sealed class ShimUtilsGoldenTests
{
    private string _root = "";

    private string Norm(string s) => s.Replace(_root, "$ROOT", StringComparison.Ordinal);

    private string E(Exception? e) => e is null ? "ok" : "err " + Norm(e.Message.Replace("\n", "|", StringComparison.Ordinal));

    private static Exception? Try(Action f)
    {
        try
        {
            f();
            return null;
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return e;
        }
    }

    private static string Q(string s) => GoText.Quote(s);

    private static string B(bool b) => b ? "true" : "false";

    private static string L(IEnumerable<uint> l) => "[" + string.Join(' ', l) + "]";

    private void Mkdir(string p) => Directory.CreateDirectory(Path.Combine(_root, p));

    private void Write(string p, string data)
    {
        Mkdir(Path.GetDirectoryName(p)!);
        File.WriteAllText(Path.Combine(_root, p), data);
    }

    private string SpecText(Spec s) => Norm(Encoding.UTF8.GetString(SpecJson.Marshal(new Spec { Annotations = s.Annotations, Mounts = s.Mounts })));

    private static StatfsResult FakeStatfs(string path) => Path.GetFileName(path) switch
    {
        "mem" or "gvisorinternaldevshm" or "shm" => new(Errno.NOERRNO, 0x01021994, 1024, 4096, 256),
        "zerofr" => new(Errno.NOERRNO, 0x01021994, 512, 0, 10),
        "zero" => new(Errno.NOERRNO, 0x01021994, 0, 4096, 0),
        "fail" => new(Errno.EACCES, 0, 0, 0, 0),
        _ => new(Errno.NOERRNO, 0xef53, 0, 4096, 100),
    };

    private static Dictionary<string, string> Ann(params string[] kv)
    {
        var a = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i + 1 < kv.Length; i += 2)
        {
            a[kv[i]] = kv[i + 1];
        }
        return a;
    }

    private static Mount M(string dst, string src, string type, params string[] opts) =>
        new() { Destination = dst, Source = src, Type = type, Options = opts.Length == 0 ? null : [.. opts] };

    [Fact]
    public void MatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        _root = Directory.CreateTempSubdirectory("gvx-shimutils-").FullName;
        string oldPods = UtilsPkg.KubeletPodsDir, oldMi = UtilsPkg.MountinfoPath, oldFuse = UtilsPkg.FuseConnectionsDir;
        Func<string, StatfsResult> oldStatfs = UtilsPkg.Statfs;
        try
        {
            UtilsPkg.KubeletPodsDir = Path.Combine(_root, "pods");
            UtilsPkg.MountinfoPath = Path.Combine(_root, "mountinfo");
            UtilsPkg.FuseConnectionsDir = Path.Combine(_root, "fusectl");
            UtilsPkg.Statfs = FakeStatfs;
            Assert.Equal(Golden.Lines("shimutils", "utils.txt"), Run());
        }
        finally
        {
            UtilsPkg.KubeletPodsDir = oldPods;
            UtilsPkg.MountinfoPath = oldMi;
            UtilsPkg.FuseConnectionsDir = oldFuse;
            UtilsPkg.Statfs = oldStatfs;
            Directory.Delete(_root, recursive: true);
        }
    }

    private List<string> Run()
    {
        var w = new List<string>();
        foreach (string k in new[] { "dev.gvisor.spec.mount.vol.type", "dev.gvisor.spec.mount.a.b.c", "dev.gvisor.spec.mount.", "other.key", "dev.gvisor.spec.mount.x" })
        {
            w.Add($"key {Q(k)} {B(UtilsPkg.IsVolumeKey(k))} {Q(UtilsPkg.VolumeName(k))} {Q(UtilsPkg.VolumeFieldName(k))}");
        }
        foreach (string o in new[] { "", "size=1", "rw,size=2k", "rw,nosize=1", " size=1", "rw," })
        {
            w.Add($"hassize {Q(o)} {B(UtilsPkg.HasSizeOption(o))}");
        }
        foreach ((string a, string b) in new[] { ("/a/b", "/a"), ("/a", "/a/"), ("/ab", "/a"), ("/a/../b", "/b"), ("/x", "/"), ("rel", "rel"), ("/a/b", "/a/b/c") })
        {
            w.Add($"subpath {Q(a)} {Q(b)} {B(UtilsPkg.IsMountOrSubpath(a, b))}");
        }
        w.Add($"lockpath {UtilsPkg.CleanupLockPath("/run/gvx", "ctr-1")}");
        Dictionary<string, string> ann = Ann("dev.gvisor.empty-dir.v.force-shared", "true", "dev.gvisor.empty-dir.w.force-shared", "maybe", "dev.gvisor.empty-dir.x.force-shared", "0");
        foreach (string v in new[] { "v", "w", "x", "y" })
        {
            w.Add($"forceshared {v} {B(UtilsPkg.EmptyDirForceShared(ann, v))}");
        }
        Spec?[] logs =
        [
            null,
            new Spec(),
            new Spec { Annotations = Ann("io.kubernetes.cri.container-type", "sandbox", "io.kubernetes.cri.sandbox-log-directory", "/var/log/pods/ns_name_uid1") },
            new Spec { Annotations = Ann("io.kubernetes.cri.container-type", "container", "io.kubernetes.cri.sandbox-log-directory", "rel/../x") },
        ];
        for (int i = 0; i < logs.Length; i++)
        {
            Spec? s = logs[i];
            string sandbox = s is null ? "-" : B(UtilsPkg.IsSandbox(s));
            string user = s is null ? "-" : UtilsPkg.UserLogPath(s);
            w.Add($"logs {i} {sandbox} {Q(user)} {Q(UtilsPkg.PanicLogPath(s))}");
        }
        string mountinfo = string.Join('\n',
            "36 35 0:51 / /mnt/fuse rw - fuse.sshfs host:/ rw",
            "37 35 0:52 / /mnt/fuse/sub rw shared:1 - fuse /dev/fuse rw",
            "38 35 0:52 / /mnt/dup rw - fuse /dev/fuse rw",
            "39 35 0:53 / /mnt/ext4 rw - ext4 /dev/sda rw",
            "40 35 0:x / /mnt/badminor rw - fuse x rw",
            "41 35 0:54 / /var/lib/kubelet/pods/uid1/volumes/kubernetes.io~csi/v/mount rw - fuse.gcsfuse x rw",
            "42 35 0:55 / /var/lib/kubelet/pods/uid1/volume-subpaths/v/c/0 rw - fuseblk x rw",
            "43 35 0:56 / /var/lib/kubelet/pods/uid2/volumes/kubernetes.io~csi/v/mount rw - fuse x rw",
            "44 35 0:57 / /var/lib/kubelet/pods/uid1/volumes/other/v rw - fuse x rw",
            "short line",
            "45 35 0:58 / /mnt/nosep rw fuse x rw",
            "46 35 0:59 / /mnt/end rw -",
            "47 35 99999999999:60 / /m rw - fuse x rw") + "\n";
        w.Add($"parse {L(UtilsPkg.ParseFuseMinorsFromMountinfo(mountinfo, null))}");

        w.Add($"findmounts-nofile {L(UtilsPkg.FindFuseMountMinors([M("", "/mnt", "")]))}");
        w.Add($"findpod-nofile {L(UtilsPkg.FindPodCSIFuseMinors("uid1"))}");
        Write("mountinfo", mountinfo);
        List<Mount>?[] mountSets = [null, [M("", "", "")], [M("", "/mnt/fuse", "")], [M("", "/mnt/fuse/sub/x/..", "")], [M("", "/mnt", "")], [M("", "/mnt/dup", ""), M("", "/m/", "")]];
        for (int i = 0; i < mountSets.Length; i++)
        {
            w.Add($"findmounts {i} {L(UtilsPkg.FindFuseMountMinors(mountSets[i]))}");
        }
        foreach (string uid in new[] { "", "uid1", "uid2", "uid3" })
        {
            w.Add($"findpod {Q(uid)} {L(UtilsPkg.FindPodCSIFuseMinors(uid))}");
        }
        w.Add($"abort-nodir {E(Try(() => UtilsPkg.AbortFuseMinors([51, 52])))}");
        Mkdir("fusectl/51");
        Write("fusectl/51/abort", "");
        Mkdir("fusectl/52/abort");
        w.Add($"abort {E(Try(() => UtilsPkg.AbortFuseMinors([51, 52, 53])))}");
        w.Add($"abort-file {Q(File.ReadAllText(Path.Combine(_root, "fusectl/51/abort")))}");
        w.Add($"abort-none {E(Try(() => UtilsPkg.AbortFuseMinors([])))}");

        var sandboxSpec = new Spec { Version = "1.0.2", Annotations = Ann("io.kubernetes.cri.sandbox-uid", "pod-uid-9", UtilsPkg.FuseAbortOnTeardownAnnotation, "true") };
        Mkdir("bundles/sb1");
        w.Add($"writespec {E(Try(() => UtilsPkg.WriteSpec(Path.Combine(_root, "bundles", "sb1"), sandboxSpec)))}");
        w.Add($"written {File.ReadAllText(Path.Combine(_root, "bundles", "sb1", "config.json"))}");
        Write("bundles/bad/config.json", "{");
        Write("bundles/sb2/config.json", """{"annotations":{"io.kubernetes.cri.sandbox-log-directory":"/var/log/pods/a_b_c_d"}}""");
        foreach (string d in new[] { "sb1", "bad", "missing" })
        {
            Spec? s = null;
            Exception? e = Try(() => s = UtilsPkg.ReadSpec(Path.Combine(_root, "bundles", d)));
            w.Add($"readspec {d} {Q(s?.Version ?? "")} {E(e)}");
        }
        Spec Ctr(string sb, params string[] extra) => new() { Annotations = Ann(["io.kubernetes.cri.sandbox-id", sb, .. extra]) };
        string bundle = Path.Combine(_root, "bundles", "ctr");
        (Spec? S, string Bundle)[] uds =
        [
            (null, bundle),
            (new Spec(), bundle),
            (new Spec { Annotations = Ann("io.kubernetes.cri.sandbox-uid", "u0", "io.kubernetes.cri.sandbox-log-directory", "/x/a_b_c") }, ""),
            (new Spec { Annotations = Ann("io.kubernetes.cri.sandbox-log-directory", "/var/log/pods/olduid") }, ""),
            (new Spec { Annotations = Ann("io.kubernetes.cri.sandbox-log-directory", "/var/log/pods/ns_name_newuid") }, ""),
            (new Spec { Annotations = Ann("io.kubernetes.cri.sandbox-log-directory", "/var/log/pods/a_b") }, ""),
            (Ctr("sb1"), bundle),
            (Ctr("sb1"), ""),
            (Ctr("sb2"), bundle),
            (Ctr("bad"), bundle),
            (Ctr("missing"), bundle),
            (Ctr(""), bundle),
        ];
        for (int i = 0; i < uds.Length; i++)
        {
            string uid = "";
            Exception? e = Try(() => uid = UtilsPkg.PodUID(uds[i].S, uds[i].Bundle));
            w.Add($"poduid {i} {Q(uid)} {E(e)}");
            w.Add($"fuseabort {i} {B(UtilsPkg.FuseAbortOnTeardown(uds[i].S, uds[i].Bundle))}");
        }
        w.Add($"fuseabort-own {B(UtilsPkg.FuseAbortOnTeardown(Ctr("sb2", UtilsPkg.FuseAbortOnTeardownAnnotation, "true"), ""))}");

        Write("runsc/c1_sandbox:c1.state", """{"goferPid":123}""");
        Write("runsc/c2_sandbox:sb9.state", """{"goferPid":456}""");
        Write("runsc/c2_sandbox:c2.state", """{"goferPid":789}""");
        Write("runsc/c3_sandbox:c3.state", """{"goferPid":"x"}""");
        Write("runsc/c4_sandbox:c4.state", """{"goferPid":-5}""");
        Write("bundles/c2/config.json", """{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb9"}}""");
        Write("bundles/c5/config.json", """{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb8"}}""");
        string runscRoot = Path.Combine(_root, "runsc");
        string Bd(string n) => Path.Combine(_root, "bundles", n);
        foreach ((string r, string b, string c) in new[]
        {
            (runscRoot, "", "c1"), (runscRoot, Bd("c2"), "c2"), (runscRoot, "", "c2"), (runscRoot, "", "c3"), (runscRoot, "", "c4"),
            (runscRoot, Bd("c5"), "c5"), ("", "", "c1"), (runscRoot, "", ""), (runscRoot, Bd("missing"), "c1"),
        })
        {
            w.Add($"goferpid {Norm(r)} {Norm(b)} {Q(c)} {UtilsPkg.FindGoferPID(r, b, c)}");
        }
        w.Add($"dead {B(UtilsPkg.IsProcessDeadOrZombie(Environment.ProcessId))} {B(UtilsPkg.IsProcessDeadOrZombie(0x7ffffff0))}");
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        w.Add($"waitexit-dead {E(Try(() => UtilsPkg.WaitForProcessExit(0x7ffffff0, stop.Token)))}");
        w.Add($"waitexit-stopped {E(Try(() => UtilsPkg.WaitForProcessExit(Environment.ProcessId, stop.Token)))}");

        Write("bundles/fc/config.json", """{"mounts":[{"destination":"/d","source":"/mnt/fuse"}]}""");
        foreach ((string uid, string b, string c) in new[] { ("uid1", "", "c"), ("", Bd("fc"), "c"), ("", Bd("missing"), "c"), ("", "", "c") })
        {
            w.Add($"abortcontainer {Q(uid)} {Norm(b)} {E(Try(() => UtilsPkg.AbortContainerFuse(uid, b, c)))}");
        }

        var cl = new ShimCleanup();
        string key = UtilsPkg.CleanupLockPath(Path.Combine(_root, "locks"), "ctr");
        int ran = 0;
        w.Add($"cleanup-ok {E(Try(() => cl.Run(CancellationToken.None, key, () => ran++)))}");
        w.Add($"cleanup-err {E(Try(() => cl.Run(CancellationToken.None, key, () =>
        {
            ran++;
            throw new RunscException("boom");
        })))}");
        w.Add($"cleanup-after ran={ran} removed={B(!File.Exists(key))}");
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        w.Add($"cleanup-canceled {E(Try(() => cl.Run(canceled.Token, key, () => ran++)))} ran={ran}");
        Write("locks/file", "");
        w.Add($"cleanup-baddir {E(Try(() => cl.Run(CancellationToken.None, Path.Combine(_root, "locks/file/x"), () => ran++)))}");

        foreach (string d in new[] { "mem", "disk", "zerofr", "full", "selfstore", "gke-gcsfuse-tmp", "forced" })
        {
            Mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/" + d);
        }
        Write("pods/uid1/volumes/kubernetes.io~empty-dir/full/data", "x");
        Write("pods/uid1/volumes/kubernetes.io~empty-dir/selfstore/.gvisor.filestore.1", "");
        Write("pods/uid1/volumes/kubernetes.io~empty-dir/gke-gcsfuse-tmp/sock", "");
        Mkdir("pods/uid1/volumes/kubernetes.io~secret/sec");
        Mkdir("pods/uid1/volumes/a/twice");
        Mkdir("pods/uid1/volumes/b/twice");
        string pods = Path.Combine(_root, "pods");
        Dictionary<string, string> SAnn(params string[] kv) => Ann(["io.kubernetes.cri.container-type", "sandbox", "io.kubernetes.cri.sandbox-uid", "uid1", .. kv]);
        Dictionary<string, string> CAnn(params string[] kv) => Ann(["io.kubernetes.cri.container-type", "container", .. kv]);
        string ed = pods + "/uid1/volumes/kubernetes.io~empty-dir/";
        const string vk = "dev.gvisor.spec.mount.";
        Spec[] vols =
        [
            new() { Annotations = SAnn(vk + "mem.type", "tmpfs") },
            new() { Annotations = SAnn(vk + "mem.type", "tmpfs", vk + "mem.options", "rw,size=1m") },
            new() { Annotations = SAnn(vk + "mem.type", "tmpfs", vk + "mem.options", "ro") },
            new() { Annotations = SAnn(vk + "disk.type", "bind") },
            new() { Annotations = SAnn(vk + "zerofr.type", "tmpfs") },
            new() { Annotations = SAnn(vk + "full.type", "bind") },
            new() { Annotations = SAnn(vk + "selfstore.type", "bind") },
            new() { Annotations = SAnn(vk + "gke-gcsfuse-tmp.type", "bind") },
            new() { Annotations = SAnn(vk + "gke-gcsfuse-tmp.type", "bind", "dev.gvisor.flag.host-uds", "all") },
            new() { Annotations = SAnn(vk + "forced.type", "tmpfs", "dev.gvisor.empty-dir.forced.force-shared", "true") },
            new() { Annotations = SAnn(vk + "sec.type", "bind") },
            new() { Annotations = SAnn(vk + "twice.type", "bind") },
            new() { Annotations = SAnn(vk + "none.type", "bind") },
            new() { Annotations = Ann(vk + "mem.type", "tmpfs") },
            new() { Annotations = SAnn(vk + "mem.share", "pod") },
            new() { Annotations = CAnn(vk + "mem.type", "tmpfs"), Mounts = [M("/m", ed + "mem", "bind", "rbind", "rw"), M("/o", "/other", "bind")] },
            new() { Annotations = CAnn(vk + "full.type", "tmpfs"), Mounts = [M("/f", ed + "full", "bind", "rbind")] },
            new() { Annotations = CAnn(vk + "gke-gcsfuse-tmp.type", "tmpfs"), Mounts = [M("/g", ed + "gke-gcsfuse-tmp", "bind")] },
            new() { Annotations = CAnn(vk + "forced.type", "tmpfs", "dev.gvisor.empty-dir.forced.force-shared", "true"), Mounts = [M("/g", ed + "forced", "bind")] },
            new() { Annotations = CAnn(vk + "sec.type", "tmpfs"), Mounts = [M("/s", pods + "/uid1/volumes/kubernetes.io~secret/sec", "bind")] },
            new() { Annotations = CAnn(vk + "mem.type", "bind"), Mounts = [M("/m", ed + "mem", "bind")] },
            new() { Annotations = SAnn(), Mounts = [M("/dev/shm", "/run/shm", "bind", "rbind", "rw")] },
            new() { Annotations = SAnn(), Mounts = [M("/dev/shm", "shm", "tmpfs"), M("/dev/shm", "/run/x/shm", "bind")] },
            new() { Annotations = SAnn(vk + "gvisorinternaldevshm.options", "size=5"), Mounts = [M("/dev/shm", "/run/fail", "bind")] },
            new() { Annotations = CAnn(), Mounts = [M("/dev/shm", "/run/shm", "bind"), M("/dev/shm", "", "tmpfs")] },
            new() { Mounts = [M("/dev/shm", "/run/shm", "bind")] },
            new() { Annotations = CAnn(), Mounts = [M("/dev/shm", "/run/shm", "tmpfs")] },
        ];
        for (int i = 0; i < vols.Length; i++)
        {
            bool ok = false;
            Exception? e = Try(() => ok = UtilsPkg.UpdateVolumeAnnotations(vols[i]));
            w.Add($"volumes {i} {B(ok)} {E(e)} {SpecText(vols[i])}");
        }
        return w;
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ShimUtilsCollection
{
    public const string Name = "ShimUtils";
}
