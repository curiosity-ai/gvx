// Replays tests/golden/runscboot/boot.txt (oracle/golden_boot.go and
// oracle/bootshadow/emit.go): the init process arguments and credentials,
// the container mount plan, small helpers, and network link and route setup
// of runsc/boot. The golden file carries every input.

using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using Gvx.Tcpip;
using HostFD = Gvx.Fd.FD;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using SpecMount = Gvx.Specs.Mount;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tests;

public sealed partial class RunscBootGoldenTests
{
    private static readonly JsonSerializerOptions s_json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static string J(IEnumerable<string>? v) => v is null ? "null" : JsonSerializer.Serialize(v.ToArray(), s_json);

    // Go's %v of a []string.
    private static string V(IEnumerable<string>? v) => "[" + string.Join(' ', v ?? []) + "]";

    private static string B(bool b) => b ? "true" : "false";

    private static string D(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string Q(string s) => GoText.Quote(s);

    private static Config NewConf(string flagsJson)
    {
        string[] flags = JsonSerializer.Deserialize<string[]>(flagsJson) ?? [];
        var fs = new FlagSet("boot", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextWriter.Null);
        Config.RegisterFlags(fs);
        Assert.Null(fs.Parse(flags));
        return Config.NewFromFlags(fs);
    }

    private static Spec ParseSpec(string json)
    {
        var spec = new Spec();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(json), spec));
        return spec;
    }

    // Go's %#x.
    private static string Hx(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    // Go's %#o.
    private static string Oct(uint v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);

    [GeneratedRegex("0x[0-9a-f]+")]
    private static partial Regex HeapAddr();

    private static string ErrStr(Exception? e) => e is null ? "" : HeapAddr().Replace(e.Message, "0xADDR");

    private static List<GoferMountConf> ParseConfs(string s)
    {
        var confs = new List<GoferMountConf>();
        if (s.Length == 0)
        {
            return confs;
        }
        foreach (string c in s.Split(','))
        {
            var gc = new GoferMountConf();
            Assert.Null(gc.Set(c));
            confs.Add(gc);
        }
        return confs;
    }

    private static void ProcCase(string[] lines, ref int i, List<string> got)
    {
        Config conf = NewConf(lines[i++]["flags ".Length..]);
        Spec spec = ParseSpec(lines[i++]["spec ".Length..]);
        Credentials? creds = Loader.GetRootCredentials(spec, conf, null);
        if (creds is null)
        {
            got.Add("creds nil");
            return;
        }
        got.Add($"creds uid={creds.RealKUID.Value} gid={creds.RealKGID.Value} extra={V(creds.ExtraKGIDs.Select(g => D(g.Value)))} p={Hx(creds.PermittedCaps.Value)} i={Hx(creds.InheritableCaps.Value)} e={Hx(creds.EffectiveCaps.Value)} b={Hx(creds.BoundingCaps.Value)} a={Hx(creds.AmbientCaps.Value)}");
        var k = new KernelT(new KernelTestPlatform());
        Gvx.Sentry.Kernel.CreateProcessArgs args;
        try
        {
            args = Loader.CreateProcessArgsFor("cid-" + CaseName, spec, conf, creds, k, null!);
        }
        catch (InvalidOperationException e)
        {
            got.Add("err " + e.Message);
            return;
        }
        string[] env = [.. args.Envv];
        Array.Sort(env, StringComparer.Ordinal);
        got.Add($"args argv={J(args.Argv)} envv={(env.Length == 0 ? "null" : J(env))} wd={Q(args.WorkingDirectory)} umask={Oct(args.Umask)} nnp={B(args.NoNewPrivs)} symlinks={args.MaxSymlinkTraversals} cid={Q(args.ContainerID)}");
        foreach (string n in LimitsPkg.FromLinuxResourceName.Keys.Order(StringComparer.Ordinal))
        {
            var l = args.Limits.Get(LimitsPkg.FromLinuxResourceName[n]);
            got.Add($"lim {n} {l.Cur} {l.Max}");
        }
    }

    private static string CaseName = "";

    private static string InternalDesc(object? v) => v switch
    {
        null => "nil",
        Gvx.Sentry.Fsimpl.Proc.InternalData d => $"proc{{marker={B(d.GVisorMarkerFile)} overrides={V(d.OverrideProcs)} save={B(d.SaveTriggerEnabled)} fscp={B(d.FSCheckpointEnabled)} name={Q(d.ContainerName)} uid={d.ContainerUID.Value} gid={d.ContainerGID.Value}}}",
        Gvx.Sentry.Fsimpl.Sys.InternalData d => $"sys{{product={Q(d.ProductName)} tpu={B(d.EnableTPUProxyPaths)}}}",
        Gvx.Sentry.Fsimpl.Gofer.InternalFilesystemOptions d => $"gofer{{{d.UniqueID.Path}}}",
        Gvx.Sentry.Fsimpl.Erofs.InternalFilesystemOptions d => $"erofs{{{d.UniqueID.ContainerName}:{d.UniqueID.Path}}}",
        Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts => "tmpfs{}",
        _ => v.GetType().Name,
    };

    private static string OptsDesc(MountOptions o) =>
        $"ro={B(o.ReadOnly)} noatime={B(o.Flags.NoATime)} noexec={B(o.Flags.NoExec)} nosuid={B(o.Flags.NoSUID)} data={Q(o.GetFilesystemOptions.Data ?? "")} internal={B(o.GetFilesystemOptions.InternalMount)}";

    private static void MountCase(string[] lines, ref int i, List<string> got)
    {
        string flags = lines[i++]["flags ".Length..];
        string specJson = lines[i++]["spec ".Length..];
        string confsLine = lines[i++]["confs".Length..].TrimStart(' ');
        Config conf = NewConf(flags);
        Spec spec = ParseSpec(specJson);
        List<GoferMountConf> confs = ParseConfs(confsLine);
        PodMountHints hints;
        try
        {
            hints = PodMountHints.NewPodMountHints(spec);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or ArgumentException)
        {
            got.Add("err hints " + e.Message);
            return;
        }
        string accessErr = "";
        var access = Gvx.Runsc.Boot.Filter.Config.HostFSAccess.None;
        try
        {
            access = Loader.ContainerHostFSAccess(conf, spec, confs, hints, false);
        }
        catch (InvalidOperationException e)
        {
            accessErr = e.Message;
        }
        got.Add($"hostfs {Gvx.Runsc.Boot.Filter.Config.HostFSAccessExtensions.String(access)} err={Q(accessErr)}");
        List<SpecMount> mounts = Loader.CompileMounts(spec, conf, "cid");
        foreach (SpecMount m in mounts)
        {
            got.Add($"compiled {m.Destination} {m.Type} {m.Source} {V(m.Options)}");
        }
        int n = confs.Count(gc => gc.ShouldUseLisafs() || gc.ShouldUseErofs());
        if (CaseName == "extra-fd")
        {
            n++;
        }
        var fds = new List<HostFD>();
        for (int j = 0; j < n; j++)
        {
            fds.Add(HostFD.New(100 + j));
        }
        if (fds.Count == 0)
        {
            got.Add("nofds");
            return;
        }
        var filestores = new List<HostFD>();
        for (int j = 1; j < confs.Count; j++)
        {
            if (confs[j].IsFilestorePresent())
            {
                filestores.Add(HostFD.New(200 + filestores.Count));
            }
        }
        // The descriptors are fake numbers. Release them, or their finalizers
        // close whatever real descriptors other tests hold under those numbers.
        try
        {
            PrepareFakeMounts(spec, conf, confs, hints, mounts, fds, filestores, got);
        }
        finally
        {
            foreach (HostFD f in fds.Concat(filestores))
            {
                f.Release();
            }
        }
    }

    private static void PrepareFakeMounts(Spec spec, Config conf, List<GoferMountConf> confs, PodMountHints hints, List<SpecMount> mounts, List<HostFD> fds, List<HostFD> filestores, List<string> got)
    {
        var l = new Loader(new LoaderArgs { ID = "sid", ProductName = "prod", Spec = spec, Conf = conf }, () => { })
        {
            MountHints = hints,
        };
        l.Root.Conf = conf;
        var cm = new ContainerMounter
        {
            L = l,
            Root = spec.Root,
            Mounts = mounts,
            GoferFDs = new FDDispenser(fds),
            GoferFilestoreFDs = new FDDispenser(filestores),
            GoferMountConfs = confs,
            ContainerID = "cid",
            ContainerName = "cname",
            Conf = conf,
        };
        got.Add($"rootfd {cm.GoferFDs.Remove()}");
        List<MountInfo> infos;
        try
        {
            infos = l.PrepareMounts(cm, conf);
        }
        catch (InvalidOperationException e)
        {
            string msg = ErrStr(e);
            got.Add("err prepare " + (msg == "fdDispenser out of fds" ? "panic: " + msg : msg));
            return;
        }
        foreach (MountInfo mi in infos)
        {
            long goferFD = mi.GoferFD?.FD ?? -1;
            long filestoreFD = mi.FilestoreFD?.FD ?? -1;
            got.Add($"prepared {mi.Mount.Destination} {mi.Mount.Type} {mi.Mount.Source} {V(mi.Mount.Options)} fd={goferFD} filestore={filestoreFD} hint={Q(mi.Hint?.Name ?? "")} conf={mi.GoferMountConf}");
            if (mi.Hint is not null && mi.Hint.ShouldShareMount())
            {
                string cerr = "";
                try
                {
                    Loader.CheckCompatible(mi.Hint, mi.Mount);
                }
                catch (InvalidOperationException e)
                {
                    cerr = e.Message;
                }
                got.Add($"shared compat={Q(cerr)}");
                continue;
            }
            string fsName;
            MountOptions opts;
            try
            {
                (fsName, opts) = Loader.GetMountNameAndOptions(spec, conf, mi, "prod", "cname", "cid");
            }
            catch (InvalidOperationException e)
            {
                got.Add("opts err " + e.Message);
                continue;
            }
            if (fsName.Length == 0)
            {
                got.Add("opts skip");
                continue;
            }
            got.Add($"opts {fsName} {OptsDesc(opts)} {InternalDesc(opts.GetFilesystemOptions.InternalData)}");
        }
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static void DumpStack(TcpipStack s, List<string> got)
    {
        foreach (var (id, info) in s.NICInfo().OrderBy(kv => (int)kv.Key))
        {
            var addrs = info.ProtocolAddresses.Select(a => $"{(int)a.Protocol}:{Hex(a.AddressWithPrefix.Address.AsSlice())}/{a.AddressWithPrefix.PrefixLen}").Order(StringComparer.Ordinal);
            got.Add($"nic {(int)id} {Q(info.Name)} up={B(info.Flags.Up)} loopback={B(info.Flags.Loopback)} multicast={B(info.Flags.Multicast)} mtu={info.MTU} addrs={V(addrs)}");
        }
        foreach (var r in s.GetRouteTable())
        {
            got.Add($"route dst={Hex(r.Destination.ID().AsSlice())}/{r.Destination.Prefix()} gw={Hex(r.Gateway.AsSlice())} nic={(int)r.NIC} mtu={r.MTU}");
        }
    }

    private static ulong s_uid;

    private static SandboxNetstackCreator NewCreator() => new(NewConf("null"), () => Interlocked.Increment(ref s_uid));

    [Fact]
    public void BootMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "runsc/boot is linux-only in Go (loader.go, limits.go), and the limits read host rlimits");
        string[] lines = Golden.Lines("runscboot", "boot.txt");
        var got = new List<string>();
        var want = new List<string>();
        int i = 0;
        while (i < lines.Length)
        {
            string line = lines[i];
            if (line.StartsWith("case proc ", StringComparison.Ordinal))
            {
                CaseName = line["case proc ".Length..];
                got.Add(line);
                got.Add(lines[i + 1]);
                got.Add(lines[i + 2]);
                i++;
                int start = i;
                ProcCase(lines, ref i, got);
                i = SkipToNextCase(lines, start + 2);
            }
            else if (line.StartsWith("case mount ", StringComparison.Ordinal))
            {
                CaseName = line["case mount ".Length..];
                got.Add(line);
                got.AddRange(lines.AsSpan(i + 1, 3));
                i++;
                int start = i;
                MountCase(lines, ref i, got);
                i = SkipToNextCase(lines, start + 3);
            }
            else if (line.StartsWith("case net ", StringComparison.Ordinal))
            {
                got.Add(line);
                string json = lines[i + 1]["netargs ".Length..];
                got.Add(lines[i + 1]);
                var args = JsonSerializer.Deserialize(json, SentryapiJson.Default.CreateLinksAndRoutesArgs)!;
                NetstackStackHolder s = new(NewCreator().NewEmptySandboxNetworkStack().TcpipStack);
                string err = "";
                try
                {
                    new Network { Stack = s.S }.CreateLinksAndRoutes(args);
                }
                catch (InvalidOperationException e)
                {
                    err = e.Message;
                }
                got.Add($"result {Q(err)}");
                DumpStack(s.S, got);
                i = SkipToNextCase(lines, i + 2);
            }
            else if (line.StartsWith("case ckp ", StringComparison.Ordinal))
            {
                got.Add(line);
                got.Add(CheckpointCase(line["case ckp ".Length..]));
                i = SkipToNextCase(lines, i + 1);
            }
            else if (line.StartsWith("case loopback ", StringComparison.Ordinal))
            {
                got.Add(line);
                bool up = line.EndsWith("true", StringComparison.Ordinal);
                DumpStack(NewCreator().CreateStackImpl(up).TcpipStack, got);
                i = SkipToNextCase(lines, i + 1);
            }
            else if (line.StartsWith("case nat ", StringComparison.Ordinal))
            {
                NatCase(lines, i, got);
                i = SkipToNextCase(lines, i + 3);
            }
            else if (line == "case compat")
            {
                i = CompatCase(lines, i, got);
            }
            else if (line == "case compatlog")
            {
                got.Add(line);
                got.Add(CompatLogCase());
                i = SkipToNextCase(lines, i + 1);
            }
            else
            {
                // The misc block runs to the first network case.
                int end = i;
                while (end < lines.Length && !lines[end].StartsWith("case ", StringComparison.Ordinal))
                {
                    end++;
                }
                Misc(got);
                i = end;
            }
        }
        want.AddRange(lines);
        Assert.Equal(want, got);
    }

    private sealed record NetstackStackHolder(TcpipStack S);

    // The checkpoint cases of oracle/bootshadow (emitCheckpointCases).
    private static string CheckpointCase(string c)
    {
        if (c.StartsWith("tsc ", StringComparison.Ordinal))
        {
            ulong[] a = c[4..].Split(' ').Select(x => ulong.Parse(x, CultureInfo.InvariantCulture)).ToArray();
            bool ok = Restorer.TscOffsetFromSnapshot(a[0], a[1], a[2], a[3], a[4], out ulong off);
            return $"tsc offset={off} ok={B(ok)}";
        }
        if (c.StartsWith("hostfs ", StringComparison.Ordinal))
        {
            var m = JsonSerializer.Deserialize<Dictionary<string, string>>(c[7..]) ?? [];
            string err = "";
            var acc = Gvx.Runsc.Boot.Filter.Config.HostFSAccess.None;
            try
            {
                acc = Loader.SavedHostFSAccess(m);
            }
            catch (InvalidOperationException e)
            {
                err = e.Message;
            }
            return $"hostfs {Gvx.Runsc.Boot.Filter.Config.HostFSAccessExtensions.String(acc)} err={Q(err)}";
        }
        if (DeviceRemapCase(c) is { } dev)
        {
            return dev;
        }
        if (FSRestoreCase(c) is { } fsr)
        {
            return fsr;
        }
        // saveopts <annotations> <files> <gofer>
        string rest = c["saveopts ".Length..];
        int sp = rest.LastIndexOf(' ');
        bool gofer = rest[(sp + 1)..] == "true";
        rest = rest[..sp];
        sp = rest.LastIndexOf(' ');
        int files = int.Parse(rest[(sp + 1)..], CultureInfo.InvariantCulture);
        var ann = JsonSerializer.Deserialize<Dictionary<string, string>>(rest[..sp]);
        var fds = new List<HostFD>();
        for (int k = 0; k < files; k++)
        {
            Assert.Equal(Gvx.Errors.Errno.NOERRNO, HostFD.Open("/dev/null", 0, 0, out HostFD? f));
            fds.Add(f!);
        }
        try
        {
            var o = Loader.SaveOptsFromSpec(new Spec { Annotations = ann }, fds, gofer);
            string json = JsonSerializer.Serialize(o, Gvx.Sentry.Control.Controlapi.ControlapiJson.Default.SaveOpts);
            int n = o.Files?.Length ?? 0;
            o.Close();
            return $"saveopts files={n} {json}";
        }
        catch (InvalidOperationException e)
        {
            return $"saveopts err={Q(e.Message)}";
        }
        finally
        {
            foreach (HostFD f in fds)
            {
                f.Close();
            }
        }
    }

    // The device remap cases of oracle/bootshadow/emit_devremap.go.
    private static string? DeviceRemapCase(string c)
    {
        static string Map<TK, TV>(Dictionary<TK, TV> m, IComparer<TK> cmp) where TK : notnull =>
            "map[" + string.Join(' ', m.OrderBy(kv => kv.Key, cmp).Select(kv => $"{kv.Key}:{kv.Value}")) + "]";
        if (c.StartsWith("nvjson ", StringComparison.Ordinal))
        {
            try
            {
                List<Gvx.Sentry.Devices.Nvproxy.DeviceRemapID>? ids = Loader.UnmarshalNvproxyDeviceRemapIDs(c[7..]);
                string parts = string.Join(' ', (ids ?? []).Select(id => $"{id.Minor}/{id.PCIVendorID}/{id.PCIDeviceID}/{id.GPUID}/{id.DeviceInstance}/{id.SubDeviceInstance}/{Q(id.UUID)}"));
                return $"nvjson n={ids?.Count ?? 0} [{parts}] {Loader.MarshalNvproxyDeviceRemapIDs(ids)}";
            }
            catch (InvalidOperationException e)
            {
                return $"nvjson err={Q(e.Message)}";
            }
        }
        if (c.StartsWith("tpujson ", StringComparison.Ordinal))
        {
            try
            {
                List<Gvx.Sentry.Devices.Tpuproxy.Vfio.TPUDeviceRemapID>? ids = Loader.UnmarshalTPUDeviceRemapIDs(c[8..]);
                string parts = string.Join(' ', (ids ?? []).Select(id => $"{Q(id.BDF)}/{id.GroupNum}"));
                return $"tpujson n={ids?.Count ?? 0} [{parts}] {Loader.MarshalTPUDeviceRemapIDs(ids)}";
            }
            catch (InvalidOperationException e)
            {
                return $"tpujson err={Q(e.Message)}";
            }
        }
        if (c.StartsWith("tpuremap ", StringComparison.Ordinal))
        {
            string[] halves = c[9..].Split(" | ");
            var oldIDs = Loader.UnmarshalTPUDeviceRemapIDs(halves[0]) ?? [];
            var newIDs = Loader.UnmarshalTPUDeviceRemapIDs(halves[1]) ?? [];
            try
            {
                var dr = Loader.MakeTPUDeviceRemapping(oldIDs, newIDs);
                return $"tpuremap bdf={Map(dr.NewBDFByOldBDF, StringComparer.Ordinal)} group={Map(dr.NewGroupByOldGroup, Comparer<uint>.Default)} groupbybdf={Map(dr.NewGroupByNewBDF, StringComparer.Ordinal)}";
            }
            catch (InvalidOperationException e)
            {
                return $"tpuremap err={Q(e.Message)}";
            }
        }
        if (c.StartsWith("nvcollect ", StringComparison.Ordinal))
        {
            var minors = new Dictionary<uint, Gvx.Devutil.GoferClient?>();
            string err = "";
            bool got = false;
            try
            {
                got = Loader.CollectContainerNvidiaRegularDevices(Gvx.Context.Background(), ParseSpec(c[10..]), NewConf("[]"), null, minors);
            }
            catch (InvalidOperationException e)
            {
                err = e.Message;
            }
            return $"nvcollect got={B(got)} minors=[{string.Join(' ', minors.Keys.Order())}] err={Q(err)}";
        }
        return null;
    }

    private static int SkipToNextCase(string[] lines, int i)
    {
        while (i < lines.Length && !lines[i].StartsWith("case ", StringComparison.Ordinal) && !lines[i].StartsWith("parseopts ", StringComparison.Ordinal))
        {
            i++;
        }
        return i;
    }

    private static void Misc(List<string> got)
    {
        foreach (string[]? opts in (string[]?[])[null, ["ro"], ["rro", "noatime", "noexec", "nosuid"], ["rw", "atime", "exec", "bind", "rbind", "bogus"]])
        {
            got.Add($"parseopts {J(opts)} {OptsDesc(Loader.ParseMountOptions(opts))}");
        }
        foreach (string[] opts in (string[][])[["size=1k", "mode=0700", "ro", "nosuid"], ["uid=1", "a=b=c"], ["mode=1,2"], ["huge=always", "gid=3"]])
        {
            string err = "";
            List<string>? rem = null, o = null;
            try
            {
                (rem, o) = Loader.ConsumeMountOptions([.. opts], "mode", "size", "uid", "gid", "huge");
            }
            catch (InvalidOperationException e)
            {
                err = e.Message;
            }
            got.Add($"consume {J(opts)} rem={J(rem)} out={J(o)} err={Q(err)}");
        }
        foreach (var (q, pp) in ((long, long)[])[(0, 0), (-1, -1), (50000, 100000), (200000, 0)])
        {
            var d = Loader.CgroupfsCPUDefaults(q, pp);
            got.Add($"cpudefaults {q} {pp} quota={d["cpu.cfs_quota_us"]} period={d["cpu.cfs_period_us"]}");
        }
        foreach (ulong m in (ulong[])[0, 1UL << 30])
        {
            var d = Loader.CgroupfsMemoryDefaults(m);
            got.Add($"memdefaults {m} map[{string.Join(' ', (d ?? []).OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}:{kv.Value}"))}]");
        }
        foreach (string n in (string[])["__no_name_0", "__no_name_17", "__no_name_x", "name", "__no_name_"])
        {
            bool ok = Loader.UnnamedContainerNumber(n, out long v);
            got.Add($"unnamed {Q(n)} {v} {B(ok)}");
        }
        Config conf = NewConf("""["-file-access-mounts=shared","-host-fifo=open","-directfs","-character-device-policy=passthrough","-inode-numbers=virtual"]""");
        got.Add($"goferdata {J(Loader.GoferMountData(7, FileAccessType.Shared, conf, false))}");
        got.Add($"goferdata {J(Loader.GoferMountData(8, FileAccessType.Exclusive, conf, true))}");
        got.Add($"goferdata {J(Loader.GoferMountData(9, FileAccessType.Exclusive, NewConf("null"), false))}");
        for (long st = 0; st <= 6; st++)
        {
            got.Add($"state {st} {((LoaderState)st).String()}");
        }
    }
}
