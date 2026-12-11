using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using Gvx.Abi.Gasket;
using Gvx.Abi.Nvgpu;
using Gvx.Abi.Tpu;
using Gvx.Marshalling;

namespace Gvx.Tests;

/// <summary>
/// Replays pkg/abi/{gasket,ib,tpu,nvgpu} helpers from tests/golden/abiext: the
/// hand-ported methods, computed variables, and the generated interface accessors.
/// </summary>
public sealed class AbiExtGoldenTests
{
    private static readonly Assembly s_abi = typeof(Nvgpu).Assembly;

    private static readonly MethodInfo s_load = typeof(AbiExtGoldenTests).GetMethod(nameof(LoadT), BindingFlags.NonPublic | BindingFlags.Static)!;

    private static readonly MethodInfo s_store = typeof(AbiExtGoldenTests).GetMethod(nameof(StoreT), BindingFlags.NonPublic | BindingFlags.Static)!;

    private static string B(bool b) => b ? "true" : "false";

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static object LoadT<T>(byte[] b) where T : unmanaged => MemoryMarshal.Read<T>(b);

    private static string StoreT<T>(object o) where T : unmanaged
    {
        T v = (T)o;
        return Hex(Marshaller.AsBytes(ref v));
    }

    /// <summary>Boxes a struct of type t read from b; interface calls then mutate the box.</summary>
    private static object Load(Type t, byte[] b) => s_load.MakeGenericMethod(t).Invoke(null, [b])!;

    private static string Store(object o) => (string)s_store.MakeGenericMethod(o.GetType()).Invoke(null, [o])!;

    private static Type TypeOf(string ns, string name) =>
        s_abi.GetType($"{ns}.{name}") ?? throw new InvalidOperationException($"missing {ns}.{name}");

    [Fact]
    public void MatchesGoVectors()
    {
        Assert.SkipUnless(!Gvx.Abi.Arch.IsArm64, "golden data is linux/amd64");
        int n = 0;
        foreach (string line in Golden.Lines("abiext", "vectors.txt"))
        {
            Assert.Equal(line, Replay(line));
            n++;
        }
        Assert.True(n > 250);
    }

    [Fact]
    public void RmAllocParamObjIsMutableThroughInterface()
    {
        IRmAllocParamType p = Nvgpu.GetRmAllocParamObj(true);
        p.SetPAllocParms(0x1234);
        p.SetStatus(7);
        Assert.Equal(0x1234UL, p.GetPAllocParms().Value);
        Assert.Equal(7U, p.GetStatus());
        Assert.IsType<NVOS21_PARAMETERS>(Nvgpu.GetRmAllocParamObj(false));
    }

    [Fact]
    public void BlankFieldsRoundTrip()
    {
        // Divergence: go_marshal skips blank (_) fields, so Go reads and writes
        // NVOS64_PARAMETERS bytes 44..47 as zero. Marshaller copies them.
        byte[] src = new byte[Marshaller.SizeBytes<NVOS64_PARAMETERS>()];
        src.AsSpan().Fill(0xa5);
        Marshaller.UnmarshalBytes(out NVOS64_PARAMETERS p, src);
        Assert.Equal(0xa5a5a5a5U, p._pad0);
        Assert.Equal(src, Marshaller.Marshal(p));
    }

    private static string Replay(string line)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "mt":
            {
                // Go GetPointer returns the struct's address; C# has no stable
                // address for a struct (docs/port/divergences.md).
                if (f[3] == "GetPointer")
                {
                    return line;
                }
                string cls = f[1][(f[1].LastIndexOf('.') + 1)..];
                Type t = TypeOf(f[1], f[2] == "-" ? cls : f[2]);
                string name = f[3] == "String" ? "ToString" : f[3];
                bool found = t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly).Any(m => m.Name == name);
                return found ? line : $"missing {t}.{name}";
            }
            case "gi":
            {
                Ioctl v = (Ioctl)typeof(Gasket).GetField(f[1])!.GetValue(null)!;
                return $"gi {f[1]} {v.Value} {v}";
            }
            case "gs":
            {
                Ioctl v = uint.Parse(f[1], CultureInfo.InvariantCulture);
                return $"gs {v.Value} {v}";
            }
            case "var":
            {
                string[] parts = f[1].Split('.');
                Type t = TypeOf($"Gvx.Abi.{parts[0]}", parts[0]);
                object v = t.GetField(parts[1])!.GetValue(null)!;
                return $"var {f[1]} {v}";
            }
            case "tm":
            {
                var m = Map(f[1]);
                ulong bar = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                var offs = m[bar].Order().ToArray();
                return $"tm {f[1]} {bar} {offs.Length}" + string.Concat(offs.Select(o => $" {o}"));
            }
            case "tl":
            {
                var m = Map(f[1]);
                ulong bar = ulong.Parse(f[2], CultureInfo.InvariantCulture), off = ulong.Parse(f[3], CultureInfo.InvariantCulture);
                bool ok = m.TryGetValue(bar, out var set) && set.Contains(off);
                return $"tl {f[1]} {bar} {off} {B(ok)}";
            }
            case "ci":
            {
                ClassID c = uint.Parse(f[1], CultureInfo.InvariantCulture);
                return $"ci {c.Value} {B(c.IsRootClient())} {c}";
            }
            case "hd":
            {
                var h = new Handle { Val = uint.Parse(f[1], CultureInfo.InvariantCulture) };
                return $"hd {h.Val} {h}";
            }
            case "ro":
            {
                bool b = bool.Parse(f[1]);
                object p = Nvgpu.GetRmAllocParamObj(b);
                int size = b ? Marshal.SizeOf<NVOS64_PARAMETERS>() : Marshal.SizeOf<NVOS21_PARAMETERS>();
                Assert.IsType(b ? typeof(NVOS64_PARAMETERS) : typeof(NVOS21_PARAMETERS), p);
                return $"ro {B(b)} {size}";
            }
            case "hs":
            {
                var o = Load(TypeOf(f[1], f[2]), Convert.FromHexString(f[3]));
                var i = (IHasStatus)o;
                uint got = i.GetStatus();
                uint v = uint.Parse(f[5], CultureInfo.InvariantCulture);
                i.SetStatus(v);
                return $"hs {f[1]} {f[2]} {f[3]} {got} {v} {Store(o)}";
            }
            case "hf":
            {
                var o = Load(TypeOf(f[1], f[2]), Convert.FromHexString(f[3]));
                var i = (IHasFrontendFD)o;
                int got = i.GetFrontendFD();
                int v = int.Parse(f[5], CultureInfo.InvariantCulture);
                i.SetFrontendFD(v);
                return $"hf {f[1]} {f[2]} {f[3]} {got} {v} {Store(o)}";
            }
            case "hp":
            {
                var o = Load(TypeOf(f[1], f[2]), Convert.FromHexString(f[3]));
                var i = (IHasPOsEvent)o;
                P64 got = i.GetPOsEvent();
                P64 v = ulong.Parse(f[5], CultureInfo.InvariantCulture);
                i.SetPOsEvent(v);
                return $"hp {f[1]} {f[2]} {f[3]} {got.Value} {v.Value} {Store(o)}";
            }
            case "hc":
            {
                var o = Load(TypeOf(f[1], f[2]), Convert.FromHexString(f[3]));
                var i = (IHasCtrlInfoList)o;
                uint size = i.ListSize();
                P64 list = i.CtrlInfoList();
                P64 v = ulong.Parse(f[6], CultureInfo.InvariantCulture);
                i.SetCtrlInfoList(v);
                return $"hc {f[1]} {f[2]} {f[3]} {size} {list.Value} {v.Value} {Store(o)}";
            }
            case "ra":
            {
                var o = Load(TypeOf(f[1], f[2]), Convert.FromHexString(f[3]));
                var i = (IRmAllocParamType)o;
                ClassID cls = i.GetHClass();
                P64 alloc = i.GetPAllocParms(), rights = i.GetPRightsRequested();
                NVOS64_PARAMETERS os64 = i.ToOS64();
                P64 a = ulong.Parse(f[8], CultureInfo.InvariantCulture), b = ulong.Parse(f[9], CultureInfo.InvariantCulture);
                i.SetPAllocParms(a);
                string setRights = "ok";
                try
                {
                    i.SetPRightsRequested(b);
                }
                catch (InvalidOperationException)
                {
                    setRights = "panic";
                }
                string after = Store(o);
                var other = MemoryMarshal.Read<NVOS64_PARAMETERS>(Convert.FromHexString(f[11]));
                i.FromOS64(other);
                return $"ra {f[1]} {f[2]} {f[3]} {cls.Value} {alloc.Value} {rights.Value} {Store(os64)} {a.Value} {b.Value} {after} {Store(other)} {Store(o)} {setRights}";
            }
            default:
                return $"unknown tag {f[0]}";
        }
    }

    private static System.Collections.Frozen.FrozenDictionary<ulong, System.Collections.Frozen.FrozenSet<ulong>> Map(string name) => name switch
    {
        "TPUV4InterruptsMap" => Tpu.TPUV4InterruptsMap,
        "TPUV4liteInterruptsMap" => Tpu.TPUV4liteInterruptsMap,
        _ => throw new InvalidOperationException(name),
    };
}
