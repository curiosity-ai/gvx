using System.Buffers;
using System.Globalization;
using System.Text;
using Gvx.Cpuid;
using Gvx.Cpuid.Amd64;
using static Gvx.Tests.CpuidGolden;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/cpuid/amd64.txt, which oracle/cpuidshadow/emit_amd64.go
/// writes from the amd64 sources of pkg/cpuid. Each golden line names a
/// query and its inputs; the test recomputes the line with the port.
/// </summary>
[Collection(CpuidLogCollection.Name)]
public sealed class CpuidAmd64GoldenTests
{
    private sealed class Wrapped(Static s) : IFunction
    {
        public Out Query(In @in) => s.Query(@in);
    }

    private static string Dump(Static s)
    {
        if (s.Count == 0)
        {
            return "-";
        }
        var parts = new List<string>();
        foreach (In @in in s.SortedInputs())
        {
            Out o = s[@in];
            parts.Add($"{X(@in.Eax)}:{X(@in.Ecx)}={X(o.Eax)},{X(o.Ebx)},{X(o.Ecx)},{X(o.Edx)}");
        }
        return string.Join(';', parts);
    }

    private static string DumpFS(FeatureSet fs) => $"{Dump((Static)fs.Function!)} {X(fs.HwCap.HwCap2)}";

    private static Static ParseDump(string d)
    {
        var s = new Static();
        if (d == "-")
        {
            return s;
        }
        foreach (string e in d.Split(';'))
        {
            string[] kv = e.Split('=');
            string[] k = kv[0].Split(':');
            string[] v = kv[1].Split(',');
            s[new In(PX32(k[0]), PX32(k[1]))] = new Out(PX32(v[0]), PX32(v[1]), PX32(v[2]), PX32(v[3]));
        }
        return s;
    }

    private static string Ints(IEnumerable<long> v)
    {
        string s = string.Join(',', v);
        return s.Length == 0 ? "." : s;
    }

    private static Feature[] ParseFeatures(string list) =>
        [.. list.Split(',').Where(x => x != "." && x.Length > 0).Select(x => (Feature)long.Parse(x, CultureInfo.InvariantCulture))];

    [Fact]
    public void MatchesGoVectors()
    {
        string[] lines = Golden.Lines("cpuid", "amd64.txt");
        var hosts = new Dictionary<string, XsaveSizes>();
        var inputs = new Dictionary<string, FeatureSet>();
        foreach (string line in lines)
        {
            List<string> f = Fields(line);
            if (f[0] == "host")
            {
                hosts[f[1]] = new XsaveSizes(uint.Parse(f[2], CultureInfo.InvariantCulture), uint.Parse(f[3], CultureInfo.InvariantCulture),
                    uint.Parse(f[4], CultureInfo.InvariantCulture), uint.Parse(f[5], CultureInfo.InvariantCulture), uint.Parse(f[6], CultureInfo.InvariantCulture));
            }
        }
        using var _ = HostXsave.Override(hosts["amx"]);
        string? caseName = null;
        foreach (string line in lines)
        {
            List<string> f = Fields(line);
            if (f[0] == "case")
            {
                caseName = f[1];
            }
            else if (f[0] == "in")
            {
                inputs[caseName!] = ParseDump(f[1]).ToFeatureSet().WithHwCap(new HwCap(0, PX(f[2])));
            }
        }

        using var logs = new LogCapture();
        string tmp = Directory.CreateTempSubdirectory("cpuid").FullName;
        int n = 0;
        try
        {
            FeatureSet fs = default;
            Static? input = null;
            foreach (string line in lines)
            {
                List<string> f = Fields(line);
                if (f[0] != "log")
                {
                    Assert.True(logs.Pending == 0, $"unexpected log {logs.Next()} before: {line}");
                }
                string got;
                switch (f[0])
                {
                    case "host":
                        got = line;
                        break;
                    case "log":
                        got = $"log {Q(logs.Next() ?? "<none>")}";
                        break;
                    case "case":
                        got = line;
                        fs = inputs[f[1]];
                        break;
                    case "in":
                        input = ParseDump(f[1]);
                        got = $"in {Dump(input)} {f[2]}";
                        break;
                    case "end":
                        got = line;
                        break;
                    default:
                        got = f[0] + " " + (IsCaseLine(f[0]) ? CaseLine(f, fs, input!, inputs, hosts) : Line(f, tmp, logs));
                        break;
                }
                if (f[0] == "intersect")
                {
                    logs.Clear(); // The emitter drops the Infof lines of Intersect.
                }
                Assert.True(line == got, $"want {line}\n got {got}");
                n++;
            }
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
        Assert.True(n > 2000, $"only {n} lines");
    }

    private static bool IsCaseLine(string kind) => kind is "normplain" or "norm" or "has" or "query" or "vendor" or "sig" or "bits" or
        "caches" or "xstate" or "amx" or "flags" or "names" or "mask" or "allowed" or "cpuinfo" or "tostatic" or "fixed" or
        "unset" or "restrictx" or "profile" or "intersect" or "subtract" or "compat" or "compatself" or "save" or "load" or
        "savewrapped";

    private static string Line(List<string> f, string tmp, LogCapture logs)
    {
        switch (f[0])
        {
            case "feat":
            {
                var feat = (Feature)long.Parse(f[1], CultureInfo.InvariantCulture);
                if (f.Count == 3)
                {
                    return $"{f[1]} {feat.Name()}";
                }
                bool ok = X86.FeatureFromString(feat.Name(), out Feature g);
                return $"{f[1]} {feat.Name()} {(long)g} {T(ok)}";
            }
            case "fromstring":
            {
                bool ok = X86.FeatureFromString(Unquote(f[1]), out Feature g);
                return $"{f[1]} {(long)g} {T(ok)}";
            }
            case "all":
                return string.Join(',', X86.AllFeatures().Select(x => (long)x));
            case "numblocks":
                return X86.NumBlocks.ToString(CultureInfo.InvariantCulture);
            case "maskfromnames":
            {
                string joined = Unquote(f[1]);
                string[]? names = joined.Length == 0 ? null : joined.Split('|');
                uint[]? blocks = X86.FeatureMaskFromNames(names, out Exception? err);
                string str = X86.FeatureMaskStringFromNames(names, out Exception? err2);
                return $"{f[1]} {GoSlice(blocks)} {Err(err)} {Q(str)} {Err(err2)}";
            }
            case "profiles":
                return $"{string.Join(',', X86.ProfileNames())} {X86.PortableProfileName}";
            case "lookup":
            {
                bool ok = X86.LookupProfile(Unquote(f[1]), out Profile p);
                return $"{f[1]} {Q(p.Name())} {T(ok)}";
            }
            case "set":
            {
                var feat = (Feature)long.Parse(f[1], CultureInfo.InvariantCulture);
                var full = new Static();
                foreach (In @in in (ReadOnlySpan<In>)[new(1), new(7), new(7, 1), new(0xd, 1), new(0x80000000), new(0x80000001)])
                {
                    full[@in] = new Out(uint.MaxValue, uint.MaxValue, uint.MaxValue, uint.MaxValue);
                }
                return $"{f[1]} {Dump(new Static().Add(feat))} {Dump(full.Remove(feat))}";
            }
            case "signature":
            {
                uint sig = PX32(f[1]);
                var s = FeatureSet.SignatureSplit(sig);
                return $"{f[1]} {s.Ef} {s.Em} {s.Pt} {s.F} {s.M} {s.Sid} {FeatureSet.X86Family(sig)}";
            }
            case "vendorregs":
            {
                uint bx = PX32(f[1]), cx = PX32(f[2]), dx = PX32(f[3]);
                Span<byte> v = stackalloc byte[12];
                FeatureSet.VendorIDFromRegs(bx, cx, dx, v);
                var r = FeatureSet.RegsFromVendorID(v);
                return $"{f[1]} {f[2]} {f[3]} {Hex(v)} {X(r.Bx)} {X(r.Cx)} {X(r.Dx)}";
            }
            case "amxsize":
            {
                uint size = PX32(f[1]), off = PX32(f[2]), n = PX32(f[3]);
                ulong xcr0 = PX(f[4]);
                return $"{f[1]} {f[2]} {f[3]} {f[4]} {X(FeatureSet.ExcludeAMXTileData(size, off, n))} {FeatureSet.AmxExtendedStateSize(xcr0, size, off, n)}";
            }
            case "loadpanic":
            {
                byte[] b = Convert.FromHexString(f[1]);
                string msg = "";
                try
                {
                    FeatureSet.LoadFunction(b);
                }
                catch (InvalidOperationException e)
                {
                    msg = e.Message;
                }
                return $"{f[1]} {Q(msg)}";
            }
            case "unmarshal":
            {
                Static.Unmarshal(Convert.FromHexString(f[1]), out string? err);
                return $"{f[1]} {Err(err)}";
            }
            case "savenil":
                return Hex(new FeatureSet(null).SaveFunction());
            case "auxv":
                return Auxv(f, tmp);
            case "auxvmissing":
            {
                // The OS error text after the path differs between Go and .NET.
                HostHwCap.TryRead(Path.Combine(tmp, "missing"), out HwCap c, out string? err);
                string want = $"err failed to read file {Path.Combine(tmp, "missing")}: ";
                Assert.StartsWith(want, Err(err));
                return $"{X(c.HwCap1)} {X(c.HwCap2)} {string.Join(' ', f.Skip(3))}";
            }
            case "cpufreq":
            {
                double freq = -1;
                if (f[1] == "missing")
                {
                    X86.ReadMaxCPUFreq(Path.Combine(tmp, "missing"), ref freq);
                    logs.Clear();
                    return $"missing {Bits(freq)}";
                }
                string p = Path.Combine(tmp, "cpuinfo");
                File.WriteAllBytes(p, Encoding.UTF8.GetBytes(Unquote(f[1])));
                X86.ReadMaxCPUFreq(p, ref freq);
                return $"{f[1]} {Bits(freq)}";
            }
            default:
                throw new InvalidDataException($"unknown golden line {f[0]}");
        }
    }

    internal static string Auxv(List<string> f, string tmp)
    {
        string p = Path.Combine(tmp, "auxv");
        File.WriteAllBytes(p, Convert.FromHexString(f[1]));
        HostHwCap.TryRead(p, out HwCap c, out string? err);
        return $"{f[1]} {X(c.HwCap1)} {X(c.HwCap2)} {Err(err)}";
    }

    private static string CaseLine(List<string> f, FeatureSet fs, Static input, Dictionary<string, FeatureSet> inputs, Dictionary<string, XsaveSizes> hosts)
    {
        switch (f[0])
        {
            case "normplain":
                using (HostXsave.Override(hosts["plain"]))
                {
                    return Dump((Static)input.ToFeatureSet().Function!);
                }
            case "norm":
                return Dump((Static)fs.Function!);
            case "has":
            {
                var has = new List<long>();
                for (long i = 0; i < 10 * 32; i++)
                {
                    if (fs.HasFeature((Feature)i))
                    {
                        has.Add(i);
                    }
                }
                return string.Join(',', has);
            }
            case "query":
            {
                string[] k = f[1].Split(':');
                Out o = fs.Query(new In(PX32(k[0]), PX32(k[1])));
                return $"{f[1]} {X(o.Eax)},{X(o.Ebx)},{X(o.Ecx)},{X(o.Edx)}";
            }
            case "vendor":
                return $"{Hex(fs.VendorID())} {T(fs.AMD())} {T(fs.Intel())}";
            case "sig":
                return $"{fs.ExtendedFamily()} {fs.ExtendedModel()} {fs.ProcessorType()} {fs.Family()} {fs.Model()} {fs.SteppingID()}";
            case "bits":
                return $"{fs.VirtualAddressBits()} {fs.PhysicalAddressBits()} {fs.CacheLine()}";
            case "caches":
            {
                Cache[] caches;
                try
                {
                    caches = fs.Caches();
                }
                catch (InvalidOperationException e)
                {
                    return $"panic {Q(e.Message)}";
                }
                var b = caches.Select(c => $"{c.Level}/{(byte)c.Type}/{T(c.FullyAssociative)}/{c.Partitions}/{c.Ways}/{c.Sets}/{T(c.InvalidateHierarchical)}/{T(c.Inclusive)}/{T(c.DirectMapped)}");
                return $"{caches.Length} {string.Join(' ', b)}";
            }
            case "xstate":
            {
                var (size, align) = fs.ExtendedStateSize();
                return $"{size} {align} {X(fs.ValidXCR0Mask())} {T(fs.UseXsave())} {T(fs.UseXsaveopt())} {T(fs.UseXsavec())} {T(fs.UseFSGSBASE())}";
            }
            case "amx":
            {
                XsaveSizes h = HostXsave.Current;
                var v = new List<ulong>();
                foreach (ulong xcr0 in (ReadOnlySpan<ulong>)[0, X86.XCR0AmxDataMask, X86.XCR0AmxCfgMask, 7])
                {
                    v.Add(fs.UseXsave() ? FeatureSet.AmxExtendedStateSize(xcr0, h.Size, h.TileDataOffset, h.TileDataSize) : 0);
                }
                return string.Join(' ', v);
            }
            case "flags":
                return Q(fs.FlagString());
            case "names":
                return Q(string.Join(' ', fs.FeatureNames()));
            case "mask":
                return fs.FeatureMaskString();
            case "allowed":
                return $"{X(fs.AllowedHWCap1())} {X(fs.AllowedHWCap2())}";
            case "cpuinfo":
            {
                ulong cpu = ulong.Parse(f[1], CultureInfo.InvariantCulture), num = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                var ms = new MemoryStream();
                fs.WriteCPUInfoTo(cpu, num, FromBits(f[3]), ms);
                return $"{f[1]} {f[2]} {f[3]} {QB(ms.ToArray())}";
            }
            case "tostatic":
                return Dump(fs.ToStatic());
            case "fixed":
                return DumpFS(fs.Fixed());
            case "unset":
            {
                FeatureSet r = fs.UnsetFSGSBASE();
                return $"{DumpFS(r)} {T(r.UseFSGSBASE())}";
            }
            case "restrictx":
            {
                ulong xcr0 = PX(f[1]);
                return $"{f[1]} {f[2]} {DumpFS(fs.RestrictXSAVE(xcr0, ParseFeatures(f[2])))}";
            }
            case "profile":
            {
                Profile p = default;
                if (f[1] != "-")
                {
                    Assert.True(X86.LookupProfile(f[1], out p));
                }
                FeatureSet r = fs.RestrictToProfile(p, out Exception? err);
                return $"{f[1]} {(err is null ? DumpFS(r) : Err(err))}";
            }
            case "intersect":
            {
                var allowed = new HashSet<Feature>(ParseFeatures(f[1]));
                FeatureSet r = fs.Intersect(allowed, out Exception? err);
                return $"{f[1]} {DumpFS(r)} {Err(err)}";
            }
            case "subtract":
                return $"{f[1]} {Ints((fs.Subtract(inputs[f[1]]) ?? []).Select(x => (long)x).Order())}";
            case "compat":
                return $"{f[1]} {Err(fs.CheckCompatible(inputs[f[1]]))}";
            case "compatself":
                return Err(fs.CheckCompatible(fs));
            case "save":
                return Hex(fs.SaveFunction());
            case "load":
                return Dump((Static)FeatureSet.LoadFunction(fs.SaveFunction()).Function!);
            case "savewrapped":
                return Hex(new FeatureSet(new Wrapped((Static)fs.Function!)).SaveFunction());
            default:
                throw new InvalidDataException($"unknown golden line {f[0]}");
        }
    }

    [Fact]
    public void HostFeatureSetIsConsistentWithTheHost()
    {
        X86.Initialize();
        FeatureSet host = X86.HostFeatureSet();
        Assert.NotNull(host.Function);
        if (!System.Runtime.Intrinsics.X86.X86Base.IsSupported)
        {
            return;
        }
        Assert.True(host.HasFeature(Feature.X86FeatureSSE2));
        Assert.Equal(System.Runtime.Intrinsics.X86.Sse42.IsSupported, host.HasFeature(Feature.X86FeatureSSE4_2));
        Assert.Equal(System.Runtime.Intrinsics.X86.Popcnt.IsSupported, host.HasFeature(Feature.X86FeaturePOPCNT));
        Assert.Equal(System.Runtime.Intrinsics.X86.Avx2.IsSupported, host.HasFeature(Feature.X86FeatureAVX2) && host.UseXsave());
        Assert.Equal(System.Runtime.Intrinsics.X86.Bmi1.IsSupported, host.HasFeature(Feature.X86FeatureBMI1));
        Assert.True(host.Intel() || host.AMD() || host.VendorID().Length == 12);
        Assert.Null(host.CheckHostCompatible());
        Assert.Equal(64u, host.CacheLine());
        // The host is a fixed Static whose AMX bits normalize removed.
        Assert.IsType<Static>(host.Function);
        Assert.False(host.HasFeature(Feature.X86FeatureAMX_TILE));
        if (host.UseXsave())
        {
            Assert.Equal((ulong)HostXsave.Host.Size, host.ExtendedStateSize().Size);
            ulong xcr0 = HostXsave.Xcr0();
            Assert.Equal(3ul, xcr0 & 3);
            Assert.Equal(System.Runtime.Intrinsics.X86.Avx.IsSupported, (xcr0 & X86.XSAVEFeatureAVX) != 0);
            Assert.True(host.AMXExtendedStateSize() <= HostXsave.Host.TileDataSize);
        }
        // Native matches the instruction for allowed leaves and hides the rest.
        var native = new Native();
        Assert.Equal(Native.Raw(new In(1)), native.Query(new In(1)));
        Assert.Equal(default, native.Query(new In(3)));
        Assert.Equal(default, native.Query(new In(0x80000007)));
    }

    [Fact]
    public void HasFeatureDoesNotAllocate()
    {
        X86.Initialize();
        FeatureSet fs = X86.HostFeatureSet();
        Feature[] all = X86.AllFeatures();
        int count = 0;
        long bytes = Alloc.Min(() =>
        {
            foreach (Feature f in all)
            {
                if (fs.HasFeature(f))
                {
                    count++;
                }
            }
            count += (int)fs.CacheLine() + (int)fs.ValidXCR0Mask() + (fs.UseXsavec() ? 1 : 0) + (fs.Intel() ? 1 : 0);
            count += (int)fs.ExtendedStateSize().Size + fs.Family();
        });
        Assert.Equal(0, bytes);
        Assert.True(count > 0);
    }

    [Fact]
    public void ToStaticKeepsAnAbsentXsave()
    {
        // Go iterates allFeatures in random order, so the XSAVE bit of
        // ToStatic is random when XSAVE is absent. The port keeps it absent.
        var s = new Static();
        s.Add(Feature.X86FeatureSSE2);
        FeatureSet fs = s.ToFeatureSet();
        for (int i = 0; i < 3; i++)
        {
            Assert.False(new FeatureSet(fs.ToStatic()).HasFeature(Feature.X86FeatureXSAVE));
            Assert.False(fs.Fixed().HasFeature(Feature.X86FeatureXSAVE));
        }
    }

    [Fact]
    public void WriteCPUInfoToBufferWriter()
    {
        var s = new Static();
        s[new In(0)] = new Out(0xd, 0x756e6547, 0x6c65746e, 0x49656e69);
        s[new In(1)] = new Out(0x806f8, 8 << 8, 0, 0);
        var b = new ArrayBufferWriter<byte>();
        s.ToFeatureSet().WriteCPUInfoTo(2, 4, double.NaN, b);
        string text = Encoding.ASCII.GetString(b.WrittenSpan);
        Assert.Contains("vendor_id\t: GenuineIntel\n", text, StringComparison.Ordinal);
        Assert.Contains("cpu MHz\t\t: NaN\n", text, StringComparison.Ordinal);
        Assert.EndsWith("power management:\n\n", text, StringComparison.Ordinal);
    }
}
