using System.Globalization;
using System.Text;
using Gvx.Cpuid;
using Gvx.Cpuid.Arm64;
using static Gvx.Tests.CpuidGolden;
using A64 = Gvx.Cpuid.Arm64.Cpuid;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/cpuid/arm64.txt. oracle/cpuidshadow/emit_arm64.go
/// writes it by compiling the arm64 sources of pkg/cpuid on the amd64 oracle
/// host, so the vectors come from the real Go code although no arm64
/// machine runs it.
/// </summary>
[Collection(CpuidLogCollection.Name)]
public sealed class CpuidArm64GoldenTests
{
    private static string DumpFS(FeatureSet fs) =>
        $"{X(fs.HwCap.HwCap1)} {X(fs.HwCap.HwCap2)} {Bits(fs.CpuFreqMHzValue)} {X(fs.CpuImplHex)} {X(fs.CpuArchDec)} {X(fs.CpuVarHex)} {X(fs.CpuPartHex)} {X(fs.CpuRevDec)}";

    private static FeatureSet ParseFS(List<string> f, int at) =>
        new(new HwCap(PX(f[at]), PX(f[at + 1])), FromBits(f[at + 2]), PX(f[at + 3]), PX(f[at + 4]), PX(f[at + 5]), PX(f[at + 6]), PX(f[at + 7]));

    [Fact]
    public void MatchesGoVectors()
    {
        string[] lines = Golden.Lines("cpuid", "arm64.txt");
        var inputs = new Dictionary<string, FeatureSet>();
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
                inputs[caseName!] = ParseFS(f, 1);
            }
        }

        using var logs = new LogCapture();
        string tmp = Directory.CreateTempSubdirectory("cpuid").FullName;
        int n = 0;
        try
        {
            FeatureSet fs = default;
            foreach (string line in lines)
            {
                List<string> f = Fields(line);
                if (f[0] != "log")
                {
                    Assert.True(logs.Pending == 0, $"unexpected log {logs.Next()} before: {line}");
                }
                if (f[0] == "case")
                {
                    fs = inputs[f[1]];
                }
                string got = f[0] switch
                {
                    "log" => $"log {Q(logs.Next() ?? "<none>")}",
                    "case" or "end" => line,
                    "in" => $"in {DumpFS(fs)}",
                    _ => f[0] + " " + Line(f, fs, inputs, tmp, logs),
                };
                Assert.True(line == got, $"want {line}\n got {got}");
                n++;
            }
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
        Assert.True(n > 600, $"only {n} lines");
    }

    private static string Line(List<string> f, FeatureSet fs, Dictionary<string, FeatureSet> inputs, string tmp, LogCapture logs)
    {
        switch (f[0])
        {
            case "feat":
            {
                var feat = (Feature)long.Parse(f[1], CultureInfo.InvariantCulture);
                bool ok = A64.FeatureFromString(feat.Name(), out Feature g);
                return $"{f[1]} {feat.Name()} {(long)g} {T(ok)}";
            }
            case "fromstring":
            {
                bool ok = A64.FeatureFromString(Unquote(f[1]), out Feature g);
                return $"{f[1]} {(long)g} {T(ok)}";
            }
            case "all":
                return string.Join(',', A64.AllFeatures().Select(x => (long)x));
            case "numblocks":
                return A64.NumBlocks.ToString(CultureInfo.InvariantCulture);
            case "maskfromnames":
            {
                string joined = Unquote(f[1]);
                string[]? names = joined.Length == 0 ? null : joined.Split('|');
                uint[]? blocks = A64.FeatureMaskFromNames(names, out Exception? err);
                string str = A64.FeatureMaskStringFromNames(names, out Exception? err2);
                return $"{f[1]} {GoSlice(blocks)} {Err(err)} {Q(str)} {Err(err2)}";
            }
            case "profiles":
                return $"{string.Join(',', A64.ProfileNames())} {A64.PortableProfileName}";
            case "lookup":
            {
                bool ok = A64.LookupProfile(Unquote(f[1]), out Profile p);
                return $"{f[1]} {Q(p.Name())} {T(ok)}";
            }
            case "idregs":
            {
                var regs = new GuestIDRegisters(PX(f[1]), PX(f[2]), PX(f[3]), PX(f[4]));
                HashSet<string> feats = IdRegisters.FeaturesFromIDRegisters(regs);
                var names = feats.ToList();
                names.Sort(string.CompareOrdinal);
                HwCap c = IdRegisters.HwcapFromFeatures(feats);
                return $"{f[1]} {f[2]} {f[3]} {f[4]} {string.Join(',', names)} {X(c.HwCap1)} {X(c.HwCap2)}";
            }
            case "midr":
            {
                ulong midr = PX(f[1]), cntfrq = PX(f[6]);
                var d = IdRegisters.DecodeMIDR(midr);
                FeatureSet r = IdRegisters.SetCPUInfo(default, midr, cntfrq);
                return $"{f[1]} {X(d.Implementer)} {X(d.Variant)} {X(d.Part)} {X(d.Revision)} {f[6]} {Bits(IdRegisters.BogoMIPS(cntfrq))} {DumpFS(r)}";
            }
            case "auxv":
                return CpuidAmd64GoldenTests.Auxv(f, tmp);
            case "auxvmissing":
            {
                HostHwCap.TryRead(Path.Combine(tmp, "missing"), out HwCap c, out string? err);
                Assert.StartsWith($"err failed to read file {Path.Combine(tmp, "missing")}: ", Err(err));
                return $"{X(c.HwCap1)} {X(c.HwCap2)} {string.Join(' ', f.Skip(3))}";
            }
            case "cpuinfofile":
            {
                if (f[1] == "missing")
                {
                    FeatureSet m = A64.ParseCPUInfoFile(Path.Combine(tmp, "missing"), default);
                    logs.Clear();
                    return $"missing {DumpFS(m)}";
                }
                string p = Path.Combine(tmp, "cpuinfo");
                File.WriteAllBytes(p, Encoding.UTF8.GetBytes(Unquote(f[1])));
                var start = new FeatureSet(default, -1, 99, 99, 99, 99, 99);
                return $"{f[1]} {DumpFS(A64.ParseCPUInfoFile(p, start))}";
            }
            case "has":
            {
                var has = new List<long>();
                for (long i = 0; i < 70; i++)
                {
                    if (fs.HasFeature((Feature)i))
                    {
                        has.Add(i);
                    }
                }
                return string.Join(',', has);
            }
            case "flags":
                return Q(fs.FlagString());
            case "names":
                return Q(string.Join(' ', fs.FeatureNames()));
            case "mask":
                return fs.FeatureMaskString();
            case "misc":
            {
                var (size, align) = fs.ExtendedStateSize();
                return $"{X(fs.AllowedHWCap1())} {X(fs.AllowedHWCap2())} {T(fs.HasPointerAuth())} {size} {align} {Bits(fs.CPUFreqMHz())}";
            }
            case "sig":
                return $"{fs.CPUImplementer()} {fs.CPUArchitecture()} {fs.CPUVariant()} {fs.CPUPartnum()} {fs.CPURevision()}";
            case "cpuinfo":
            {
                ulong cpu = ulong.Parse(f[1], CultureInfo.InvariantCulture), num = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                var ms = new MemoryStream();
                fs.WriteCPUInfoTo(cpu, num, FromBits(f[3]), ms);
                return $"{f[1]} {f[2]} {f[3]} {QB(ms.ToArray())}";
            }
            case "profile":
            {
                Profile p = default;
                if (f[1] != "-")
                {
                    Assert.True(A64.LookupProfile(f[1], out p));
                }
                FeatureSet r = fs.RestrictToProfile(p, out Exception? err);
                return $"{f[1]} {(err is null ? DumpFS(r) : Err(err))}";
            }
            case "guestid":
            {
                var regs = new GuestIDRegisters(PX(f[1]), PX(f[2]), PX(f[3]), PX(f[4]));
                return $"{f[1]} {f[2]} {f[3]} {f[4]} {DumpFS(fs.RestrictToGuestIDRegisters(regs))}";
            }
            case "subtract":
            {
                string s = string.Join(',', (fs.Subtract(inputs[f[1]]) ?? []).Select(x => (long)x).Order());
                return $"{f[1]} {(s.Length == 0 ? "." : s)}";
            }
            case "compat":
                return $"{f[1]} {Err(fs.CheckCompatible(inputs[f[1]]))}";
            case "intersect":
            {
                fs.Intersect(new HashSet<Feature> { Feature.ARM64FeatureFP }, out Exception? err);
                return Err(err);
            }
            case "fixed":
                return DumpFS(fs.Fixed());
            case "unset":
                return DumpFS(fs.UnsetFSGSBASE());
            default:
                throw new InvalidDataException($"unknown golden line {f[0]}");
        }
    }

    [Fact]
    public void HasFeatureDoesNotAllocate()
    {
        var fs = new FeatureSet(new HwCap(A64.armv82HWCap1, A64.HWCAP2_BF16));
        Feature[] all = A64.AllFeatures();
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
            count += (int)(fs.AllowedHWCap1() + fs.AllowedHWCap2()) + (fs.HasPointerAuth() ? 1 : 0);
            count += fs.RestrictToProfile(default, out _).HasFeature(Feature.ARM64FeatureFP) ? 1 : 0;
        });
        Assert.True(bytes > 0, "RestrictToProfile(default) allocates its error");
        bytes = Alloc.Min(() =>
        {
            foreach (Feature f in all)
            {
                if (fs.HasFeature(f))
                {
                    count++;
                }
            }
            count += (int)(fs.AllowedHWCap1() + fs.AllowedHWCap2()) + (fs.HasPointerAuth() ? 1 : 0);
            Assert.True(A64.LookupProfile("armv8.1", out Profile p));
            count += fs.RestrictToProfile(p, out _).HasFeature(Feature.ARM64FeatureATOMICS) ? 1 : 0;
        });
        Assert.Equal(0, bytes);
        Assert.True(count > 0);
    }

    [Fact]
    public void HostFeatureSetIsConsistentWithTheHost()
    {
        A64.Initialize();
        FeatureSet host = A64.HostFeatureSet();
        if (!System.Runtime.Intrinsics.Arm.ArmBase.IsSupported)
        {
            // Not an arm64 host: Linux still reads AT_HWCAP of this process.
            Assert.Equal((528ul, 16ul), host.ExtendedStateSize());
            return;
        }
        Assert.Equal(System.Runtime.Intrinsics.Arm.AdvSimd.IsSupported, host.HasFeature(Feature.ARM64FeatureASIMD));
        Assert.Equal(System.Runtime.Intrinsics.Arm.Crc32.IsSupported, host.HasFeature(Feature.ARM64FeatureCRC32));
        Assert.Equal(System.Runtime.Intrinsics.Arm.Aes.IsSupported, host.HasFeature(Feature.ARM64FeatureAES));
        Assert.Null(host.CheckHostCompatible());
    }
}
