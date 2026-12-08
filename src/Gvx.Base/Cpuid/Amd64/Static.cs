// Port of pkg/cpuid/native_amd64.go (In, Out, Function, Native) and
// pkg/cpuid/static_amd64.go (Static).

using System.Buffers.Binary;
using System.Collections;
using System.Runtime.Intrinsics.X86;
using static Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Cpuid.Amd64;

/// <summary>The input of a CPUID query (Go <c>cpuid.In</c>).</summary>
public struct In(uint eax, uint ecx = 0) : IEquatable<In>
{
    public uint Eax = eax;
    public uint Ecx = ecx;

    /// <summary>Drops the ECX value of leaves that ignore it.</summary>
    internal void Normalize()
    {
        switch (Eax)
        {
            case (uint)vendorID:
            case (uint)featureInfo:
            case (uint)intelCacheDescriptors:
            case (uint)extendedFunctionInfo:
            case (uint)extendedFeatures:
            case (uint)processorBrandString2:
            case (uint)processorBrandString3:
            case (uint)processorBrandString4:
            case (uint)l1CacheAndTLBInfo:
            case (uint)l2CacheInfo:
            case (uint)addressSizes:
            case (uint)amdMemoryEncryptionInfo:
                Ecx = 0;
                break;
        }
    }

    public readonly bool Equals(In other) => Eax == other.Eax && Ecx == other.Ecx;

    public override readonly bool Equals(object? obj) => obj is In other && Equals(other);

    public override readonly int GetHashCode() => (int)(Eax ^ (Ecx * 0x9E3779B9u));

    public static bool operator ==(In a, In b) => a.Equals(b);

    public static bool operator !=(In a, In b) => !a.Equals(b);

    /// <summary>Formats like Go's %+v.</summary>
    public override readonly string ToString() => $"{{Eax:{Eax} Ecx:{Ecx}}}";

    internal static In Of(ulong fn) => new((uint)fn, (uint)(fn >> 32));
}

/// <summary>The output of a CPUID query (Go <c>cpuid.Out</c>).</summary>
public struct Out(uint eax, uint ebx, uint ecx, uint edx) : IEquatable<Out>
{
    public uint Eax = eax;
    public uint Ebx = ebx;
    public uint Ecx = ecx;
    public uint Edx = edx;

    public readonly bool Equals(Out other) => Eax == other.Eax && Ebx == other.Ebx && Ecx == other.Ecx && Edx == other.Edx;

    public override readonly bool Equals(object? obj) => obj is Out other && Equals(other);

    public override readonly int GetHashCode() => HashCode.Combine(Eax, Ebx, Ecx, Edx);

    public static bool operator ==(Out a, Out b) => a.Equals(b);

    public static bool operator !=(Out a, Out b) => !a.Equals(b);

    /// <summary>Formats like Go's %+v.</summary>
    public override readonly string ToString() => $"{{Eax:{Eax} Ebx:{Ebx} Ecx:{Ecx} Edx:{Edx}}}";
}

/// <summary>A CPUID function: the native instruction or a Static table (Go <c>cpuid.Function</c>).</summary>
public interface IFunction
{
    Out Query(In @in);
}

/// <summary>A feature set that allows changes (Go <c>cpuid.ChangeableSet</c>).</summary>
public interface IChangeableSet
{
    Out Query(In @in);

    void Set(In @in, Out @out);
}

/// <summary>
/// Executes CPUID on the host (Go <c>cpuid.Native</c>). Leaves outside the
/// allowed lists, and every leaf on a host without x86 CPUID, read as zero.
/// </summary>
public sealed class Native : IFunction
{
    private static ReadOnlySpan<bool> AllowedBasicFunctions =>
    [
        true, true, true, false, true, false, false, true, false, false, false, false, false, true,
    ];

    private static ReadOnlySpan<bool> AllowedExtendedFunctions =>
    [
        true, true, true, true, true, true, true, false, true, false, false, false, false, false, false, false,
        false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true,
    ];

    internal static bool IsAllowedBasic(uint eax) => eax < (uint)AllowedBasicFunctions.Length && AllowedBasicFunctions[(int)eax];

    internal static bool IsAllowedExtended(uint l) => l < (uint)AllowedExtendedFunctions.Length && AllowedExtendedFunctions[(int)l];

    internal static int BasicCount => AllowedBasicFunctions.Length;

    internal static int ExtendedCount => AllowedExtendedFunctions.Length;

    /// <inheritdoc/>
    public Out Query(In @in)
    {
        if (IsAllowedBasic(@in.Eax) || (@in.Eax >= (uint)extendedStart && IsAllowedExtended(@in.Eax - (uint)extendedStart)))
        {
            return Raw(@in);
        }
        return default;
    }

    /// <summary>
    /// Executes CPUID without the allow list (Go <c>native</c>). Hosts
    /// without CPUID answer from <see cref="ReferenceCpu"/>.
    /// </summary>
    internal static Out Raw(In @in)
    {
        if (!X86Base.IsSupported)
        {
            return ReferenceCpu.Query(@in);
        }
        (int a, int b, int c, int d) = X86Base.CpuId((int)@in.Eax, (int)@in.Ecx);
        return new Out((uint)a, (uint)b, (uint)c, (uint)d);
    }
}

/// <summary>
/// A fixed x86-64 CPU that stands in for the host on hosts without CPUID
/// (arm64). Go builds amd64 code only for amd64 hosts; the port carries both
/// architectures, so amd64 code paths that read the host (XSAVE sizes, the
/// host feature set) need an answer. The CPU is an Intel Haswell-class
/// x86-64-v3 part with x87, SSE, and AVX XSAVE state (832 bytes), no AVX-512
/// and no AMX. See docs/port/divergences.md.
/// </summary>
internal static class ReferenceCpu
{
    internal static Out Query(In @in) => @in.Eax switch
    {
        // Highest basic leaf 0xd, "GenuineIntel".
        0x0 => new Out(0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
        // Family 6 model 0x3c stepping 3; 64-byte CLFLUSH lines. ECX: SSE3,
        // PCLMULQDQ, SSSE3, FMA, CX16, SSE4.1, SSE4.2, MOVBE, POPCNT, AES,
        // XSAVE, OSXSAVE, AVX, F16C. EDX: FPU through SSE2.
        0x1 => new Out(0x000306c3, 0x00000800, 0x3ed83203, 0x078bfbff),
        // BMI1, AVX2, BMI2.
        0x7 when @in.Ecx == 0 => new Out(0, 0x00000128, 0, 0),
        // XSAVE: x87, SSE, and AVX enabled; 832 bytes.
        0xd when @in.Ecx == 0 => new Out(0x7, 832, 832, 0),
        // AVX state: 256 bytes at offset 576.
        0xd when @in.Ecx == 2 => new Out(256, 576, 0, 0),
        0x80000000 => new Out(0x80000008, 0, 0, 0),
        // LAHF and LZCNT; SYSCALL, NX, RDTSCP, and long mode.
        0x80000001 => new Out(0, 0, 0x00000021, 0x28100800),
        // 39 physical and 48 linear address bits.
        0x80000008 => new Out(0x00003027, 0, 0, 0),
        _ => default,
    };
}

/// <summary>
/// A static CPUID function (Go <c>cpuid.Static</c>, a <c>map[In]Out</c>).
/// Like a Go map, reading an absent input yields zero.
/// </summary>
public sealed class Static : IFunction, IChangeableSet, IEnumerable<KeyValuePair<In, Out>>
{
    private readonly Dictionary<In, Out> _m;

    public Static() => _m = [];

    public Static(int capacity) => _m = new Dictionary<In, Out>(capacity);

    /// <summary>The number of entries.</summary>
    public int Count => _m.Count;

    /// <summary>Reads (zero when absent) or writes one entry.</summary>
    public Out this[In @in]
    {
        get => _m.GetValueOrDefault(@in);
        set => _m[@in] = value;
    }

    public bool ContainsKey(In @in) => _m.ContainsKey(@in);

    /// <summary>Removes an entry (Go <c>delete(s, in)</c>).</summary>
    public void Delete(In @in) => _m.Remove(@in);

    /// <summary>Returns a copy of s.</summary>
    public Static Clone()
    {
        var c = new Static(_m.Count);
        foreach (var kv in _m)
        {
            c._m[kv.Key] = kv.Value;
        }
        return c;
    }

    /// <summary>Adds a feature.</summary>
    public Static Add(Feature feature)
    {
        feature.SetIn(this, true);
        return this;
    }

    /// <summary>Removes a feature.</summary>
    public Static Remove(Feature feature)
    {
        feature.SetIn(this, false);
        return this;
    }

    /// <inheritdoc/>
    public void Set(In @in, Out @out) => _m[@in] = @out;

    /// <inheritdoc/>
    public Out Query(In @in)
    {
        @in.Normalize();
        return _m.GetValueOrDefault(@in);
    }

    /// <summary>Converts a static specification to a FeatureSet.</summary>
    public FeatureSet ToFeatureSet()
    {
        Static ns = Clone();
        ns.Normalize();
        return new FeatureSet(ns, default);
    }

    /// <summary>Normalizes extended state information.</summary>
    internal void Normalize()
    {
        // AMX is not supported, so hide it from applications.
        Remove(Feature.X86FeatureAMX_BF16);
        Remove(Feature.X86FeatureAMX_TILE);
        Remove(Feature.X86FeatureAMX_INT8);
        var fs = new FeatureSet(this, default);
        if (fs.HasFeature(Feature.X86FeatureXSAVE))
        {
            XsaveSizes host = HostXsave.Current;
            var @in = new In((uint)xSaveInfo);
            Out o = this[@in];
            Out tileData = this[new In((uint)xSaveInfo, (uint)amxTileDataComponent)];
            o.Ebx = FeatureSet.ExcludeAMXTileData(o.Ebx, tileData.Ebx, tileData.Eax);
            o.Ecx = FeatureSet.ExcludeAMXTileData(o.Ecx, tileData.Ebx, tileData.Eax);
            // Override local FPU sizes, which must be fixed.
            o.Ecx = Math.Max(o.Ecx, FeatureSet.ExcludeAMXTileData(host.MaxSize, host.TileDataOffset, host.TileDataSize));
            o.Ebx = Math.Max(o.Ebx, FeatureSet.ExcludeAMXTileData(host.Size, host.TileDataOffset, host.TileDataSize));
            o.Eax &= ~(uint)(XCR0AmxCfgMask | XCR0AmxDataMask);
            this[@in] = o;
            Delete(new In((uint)xSaveInfo, (uint)amxTileCfgComponent));
            Delete(new In((uint)xSaveInfo, (uint)amxTileDataComponent));
        }
    }

    /// <summary>The inputs of s sorted by EAX, then ECX.</summary>
    internal In[] SortedInputs()
    {
        var ins = new In[_m.Count];
        _m.Keys.CopyTo(ins, 0);
        Array.Sort(ins, static (a, b) => a.Eax != b.Eax ? a.Eax.CompareTo(b.Eax) : a.Ecx.CompareTo(b.Ecx));
        return ins;
    }

    /// <summary>
    /// Returns s as In.Eax, In.Ecx, Out.Eax, Out.Ebx, Out.Ecx, and Out.Edx
    /// little-endian uint32s for each entry, sorted by input (Go
    /// <c>Static.marshal</c>).
    /// </summary>
    internal byte[] Marshal() => AppendMarshal([]);

    /// <summary>Returns prefix followed by the marshaled entries of s.</summary>
    internal byte[] AppendMarshal(ReadOnlySpan<byte> prefix)
    {
        In[] ins = SortedInputs();
        var b = new byte[prefix.Length + ins.Length * (int)staticEntrySize];
        prefix.CopyTo(b);
        Span<byte> p = b.AsSpan(prefix.Length);
        foreach (In @in in ins)
        {
            Out o = _m[@in];
            BinaryPrimitives.WriteUInt32LittleEndian(p, @in.Eax);
            BinaryPrimitives.WriteUInt32LittleEndian(p[4..], @in.Ecx);
            BinaryPrimitives.WriteUInt32LittleEndian(p[8..], o.Eax);
            BinaryPrimitives.WriteUInt32LittleEndian(p[12..], o.Ebx);
            BinaryPrimitives.WriteUInt32LittleEndian(p[16..], o.Ecx);
            BinaryPrimitives.WriteUInt32LittleEndian(p[20..], o.Edx);
            p = p[(int)staticEntrySize..];
        }
        return b;
    }

    /// <summary>The inverse of <see cref="Marshal"/> (Go <c>unmarshalStatic</c>).</summary>
    internal static Static? Unmarshal(ReadOnlySpan<byte> b, out string? err)
    {
        if (b.Length % (int)staticEntrySize != 0)
        {
            err = $"invalid static CPUID function length {b.Length}";
            return null;
        }
        var s = new Static(b.Length / (int)staticEntrySize);
        In prev = default;
        for (int i = 0; !b.IsEmpty; i++, b = b[(int)staticEntrySize..])
        {
            var @in = new In(BinaryPrimitives.ReadUInt32LittleEndian(b), BinaryPrimitives.ReadUInt32LittleEndian(b[4..]));
            if (i > 0 && (prev.Eax > @in.Eax || (prev.Eax == @in.Eax && prev.Ecx >= @in.Ecx)))
            {
                err = $"unsorted or duplicate CPUID input {@in} after {prev}";
                return null;
            }
            prev = @in;
            s._m[@in] = new Out(
                BinaryPrimitives.ReadUInt32LittleEndian(b[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(b[12..]),
                BinaryPrimitives.ReadUInt32LittleEndian(b[16..]),
                BinaryPrimitives.ReadUInt32LittleEndian(b[20..]));
        }
        err = null;
        return s;
    }

    public Dictionary<In, Out>.Enumerator GetEnumerator() => _m.GetEnumerator();

    IEnumerator<KeyValuePair<In, Out>> IEnumerable<KeyValuePair<In, Out>>.GetEnumerator() => _m.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => _m.GetEnumerator();
}
