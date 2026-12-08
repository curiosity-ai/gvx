// Port of pkg/cpuid/cpuid_amd64.go, the FeatureSet methods of
// pkg/cpuid/cpuid.go, pkg/cpuid/static_amd64.go (Fixed, ToStatic),
// pkg/cpuid/native_amd64.go (Intersect), and
// pkg/cpuid/guest_xplat_amd64.go.

using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using static Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Cpuid.Amd64;

/// <summary>Parameters of one cache (Go <c>cpuid.Cache</c>).</summary>
public readonly record struct Cache(
    uint Level,
    CacheType Type,
    bool FullyAssociative,
    uint Partitions,
    uint Ways,
    uint Sets,
    bool InvalidateHierarchical,
    bool Inclusive,
    bool DirectMapped);

/// <summary>
/// CPU features in terms of CPUID leaves and bits, plus the HWCAP bits of the
/// auxiliary vector (Go <c>cpuid.FeatureSet</c> on amd64). A default value has
/// no function and throws on use, as Go panics.
/// </summary>
public readonly partial struct FeatureSet
{
    /// <summary>The underlying CPUID function.</summary>
    public readonly IFunction? Function;

    internal readonly HwCap HwCap;

    public FeatureSet(IFunction? function) => Function = function;

    internal FeatureSet(IFunction? function, HwCap hwCap)
    {
        Function = function;
        HwCap = hwCap;
    }

    internal FeatureSet WithHwCap(HwCap hwCap) => new(Function, hwCap);

    /// <summary>Executes a CPUID query through <see cref="Function"/>.</summary>
    public Out Query(In @in) => Function!.Query(@in);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Out QueryFn(ulong fn) => Function!.Query(In.Of(fn));

    /// <summary>Tests whether feature is in the set.</summary>
    public bool HasFeature(Feature feature) => feature.Check(this);

    private static byte[] VendorIDFromRegs(uint bx, uint cx, uint dx)
    {
        var r = new byte[12];
        VendorIDFromRegs(bx, cx, dx, r);
        return r;
    }

    /// <summary>Converts three registers into the 12-byte vendor ID.</summary>
    internal static void VendorIDFromRegs(uint bx, uint cx, uint dx, Span<byte> r)
    {
        for (int i = 0; i < 4; i++)
        {
            r[i] = (byte)(bx >> (i * 8));
            r[4 + i] = (byte)(dx >> (i * 8));
            r[8 + i] = (byte)(cx >> (i * 8));
        }
    }

    /// <summary>
    /// Merges a 12-byte vendor ID back to registers. Go uses byte 10 twice for
    /// dx and never byte 11; the port keeps that.
    /// </summary>
    internal static (uint Bx, uint Cx, uint Dx) RegsFromVendorID(ReadOnlySpan<byte> r)
    {
        uint bx = r[0] | (uint)r[1] << 8 | (uint)r[2] << 16 | (uint)r[3] << 24;
        uint cx = r[4] | (uint)r[5] << 8 | (uint)r[6] << 16 | (uint)r[7] << 24;
        uint dx = r[8] | (uint)r[9] << 8 | (uint)r[10] << 16 | (uint)r[10] << 24;
        return (bx, cx, dx);
    }

    /// <summary>The 12-byte vendor ID returned in ebx:edx:ecx for eax=0.</summary>
    public byte[] VendorID()
    {
        Out o = QueryFn(vendorID);
        return VendorIDFromRegs(o.Ebx, o.Ecx, o.Edx);
    }

    /// <summary>Writes the vendor ID into r without allocating.</summary>
    public void VendorID(Span<byte> r)
    {
        Out o = QueryFn(vendorID);
        VendorIDFromRegs(o.Ebx, o.Ecx, o.Edx, r[..12]);
    }

    /// <summary>Deconstructs the signature dword.</summary>
    internal static (byte Ef, byte Em, byte Pt, byte F, byte M, byte Sid) SignatureSplit(uint v) =>
        ((byte)(v >> 20), (byte)((v >> 16) & 0xf), (byte)((v >> 12) & 0x3), (byte)((v >> 8) & 0xf), (byte)((v >> 4) & 0xf), (byte)(v & 0xf));

    private uint Signature => QueryFn(featureInfo).Eax;

    /// <summary>Part of the processor signature.</summary>
    public byte ExtendedFamily() => SignatureSplit(Signature).Ef;

    /// <summary>Part of the processor signature.</summary>
    public byte ExtendedModel() => SignatureSplit(Signature).Em;

    /// <summary>Part of the processor signature.</summary>
    public byte ProcessorType() => SignatureSplit(Signature).Pt;

    /// <summary>Part of the processor signature.</summary>
    public byte Family() => SignatureSplit(Signature).F;

    /// <summary>Part of the processor signature.</summary>
    public byte Model() => SignatureSplit(Signature).M;

    /// <summary>Part of the processor signature.</summary>
    public byte SteppingID() => SignatureSplit(Signature).Sid;

    /// <summary>The number of bits available for virtual addresses.</summary>
    public uint VirtualAddressBits() => (QueryFn(addressSizes).Eax >> 8) & 0xff;

    /// <summary>
    /// The number of bits available for physical addresses, less the AMD
    /// memory encryption reduction.
    /// </summary>
    public uint PhysicalAddressBits()
    {
        uint physBits = QueryFn(addressSizes).Eax & 0xff;
        if (!AMD())
        {
            return physBits;
        }
        if (QueryFn(extendedFunctionInfo).Eax < (uint)amdMemoryEncryptionInfo)
        {
            return physBits;
        }
        Out memEnc = QueryFn(amdMemoryEncryptionInfo);
        if ((memEnc.Eax & amdMemoryEncryptionFeatureMask) == 0)
        {
            return physBits;
        }
        // Match Linux's arch/x86/kernel/cpu/amd.c:early_detect_mem_encrypt().
        return physBits - ((memEnc.Ebx >> (int)amdPhysAddrReductionShift) & (uint)amdPhysAddrReductionMask);
    }

    /// <summary>
    /// The caches of the CPU. Only Intel reports them; other vendors return
    /// an empty array. Throws when cache line sizes disagree, as Go panics.
    /// </summary>
    public Cache[] Caches()
    {
        if (!Intel())
        {
            return [];
        }
        uint cacheLine = CacheLine();
        var caches = new List<Cache>();
        for (uint i = 0; ; i++)
        {
            Out o = Query(new In((uint)intelDeterministicCacheParams, i));
            var t = (CacheType)(o.Eax & 0xf);
            if (t == CacheType.cacheNull)
            {
                break;
            }
            uint lineSize = (o.Ebx & 0xfff) + 1;
            if (lineSize != cacheLine)
            {
                ThrowCacheLine(lineSize, cacheLine);
            }
            caches.Add(new Cache(
                Type: t,
                Level: (o.Eax >> 5) & 0x7,
                FullyAssociative: ((o.Eax >> 9) & 1) == 1,
                Partitions: ((o.Ebx >> 12) & 0x3ff) + 1,
                Ways: ((o.Ebx >> 22) & 0x3ff) + 1,
                Sets: o.Ecx + 1,
                InvalidateHierarchical: (o.Edx & 1) == 0,
                Inclusive: ((o.Edx >> 1) & 1) == 1,
                DirectMapped: ((o.Edx >> 2) & 1) == 0));
        }
        return [.. caches];
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowCacheLine(uint lineSize, uint cacheLine) =>
        throw new InvalidOperationException($"Mismatched cache line size: {lineSize} vs {cacheLine}");

    /// <summary>The size of a cache line in bytes.</summary>
    public uint CacheLine() => 8 * (QueryFn(featureInfo).Ebx >> 8) & 0xff;

    /// <summary>
    /// The CPU family printed in /proc/cpuinfo (Linux
    /// arch/x86/lib/cpu.c:x86_family()).
    /// </summary>
    internal static uint X86Family(uint sig)
    {
        uint family = (sig >> 8) & 0xf;
        if (family == 0xf)
        {
            family += (sig >> 20) & 0xff;
        }
        return family;
    }

    /// <summary>The host CPU frequency to report in /proc/cpuinfo.</summary>
    public double CPUFreqMHz() => Cpuid.CpuFreqMHz;

    /// <summary>
    /// Writes the /proc/cpuinfo section of one CPU. freqMHz is reported as the
    /// CPU frequency.
    /// </summary>
    public void WriteCPUInfoTo(ulong cpu, ulong numCPU, double freqMHz, Stream w)
    {
        var b = new ArrayBufferWriter<byte>(1024);
        WriteCPUInfoTo(cpu, numCPU, freqMHz, b);
        w.Write(b.WrittenSpan);
    }

    /// <summary>Writes the /proc/cpuinfo section of one CPU into b.</summary>
    public void WriteCPUInfoTo(ulong cpu, ulong numCPU, double freqMHz, IBufferWriter<byte> b)
    {
        uint ax = QueryFn(featureInfo).Eax;
        var sig = SignatureSplit(ax);
        Span<byte> vendor = stackalloc byte[12];
        VendorID(vendor);
        Put(b, $"processor\t: {cpu}\nvendor_id\t: ");
        b.Write(vendor);
        uint cacheLine = CacheLine();
        Put(b, $"\ncpu family\t: {X86Family(ax)}\n");
        Put(b, $"model\t\t: {(byte)(((sig.Em << 4) & 0xff) | sig.M)}\n");
        Put(b, "model name\t: unknown\n");
        Put(b, "stepping\t: unknown\n");
        Put(b, $"cpu MHz\t\t: {GoText.FormatFixed(freqMHz, 3)}\n");
        Put(b, "cache size\t: 8192 KB\n");
        Put(b, "physical id\t: 0\n");
        Put(b, $"siblings\t: {numCPU}\n");
        Put(b, $"core id\t\t: {cpu}\n");
        Put(b, $"cpu cores\t: {numCPU}\n");
        Put(b, $"apicid\t\t: {cpu}\n");
        Put(b, $"initial apicid\t: {cpu}\n");
        Put(b, "fpu\t\t: yes\n");
        Put(b, "fpu_exception\t: yes\n");
        Put(b, $"cpuid level\t: {(uint)xSaveInfo}\n");
        Put(b, "wp\t\t: yes\n");
        Put(b, $"flags\t\t: {FlagString()}\n");
        Put(b, $"bogomips\t: {GoText.FormatFixed(freqMHz, 2)}\n");
        Put(b, $"clflush size\t: {cacheLine}\n");
        Put(b, $"cache_alignment\t: {cacheLine}\n");
        Put(b, "address sizes\t: 46 bits physical, 48 bits virtual\n");
        Put(b, "power management:\n");
        // The /proc/cpuinfo file ends with an extra newline.
        Put(b, "\n");
    }

    private static void Put(IBufferWriter<byte> b, string s)
    {
        Span<byte> dst = b.GetSpan(Encoding.UTF8.GetByteCount(s));
        int n = Encoding.UTF8.GetBytes(s, dst);
        b.Advance(n);
    }

    private static ReadOnlySpan<byte> AuthenticAMD => "AuthenticAMD"u8;

    private static ReadOnlySpan<byte> GenuineIntel => "GenuineIntel"u8;

    private bool VendorIs(ReadOnlySpan<byte> want)
    {
        Span<byte> v = stackalloc byte[12];
        VendorID(v);
        return v.SequenceEqual(want);
    }

    /// <summary>Reports whether fs describes an AMD CPU.</summary>
    public bool AMD() => VendorIs(AuthenticAMD);

    /// <summary>Reports whether fs describes an Intel CPU.</summary>
    public bool Intel() => VendorIs(GenuineIntel);

    /// <summary>
    /// The bytes needed to save the extended state of the enabled features
    /// and the boundary it must be aligned to.
    /// </summary>
    public (ulong Size, ulong Align) ExtendedStateSize()
    {
        if (UseXsave())
        {
            return (HostXsave.Current.Size, 64);
        }
        // Without xsave, fxsave requires 512 bytes aligned to 16 bytes.
        return (512, 16);
    }

    /// <summary>
    /// Returns size without the AMX TILEDATA state component if TILEDATA lies
    /// at the end of the XSAVE area.
    /// </summary>
    internal static uint ExcludeAMXTileData(uint size, uint tileDataOffset, uint tileDataSize)
    {
        if (tileDataOffset != 0 && tileDataSize != 0 && tileDataOffset + tileDataSize == size)
        {
            return tileDataOffset;
        }
        return size;
    }

    internal static ulong AmxExtendedStateSize(ulong xcr0, uint xsaveSize, uint tileDataOffset, uint tileDataSize)
    {
        // TILECFG is not part of AMX extended state, only TILEDATA.
        if ((xcr0 & XCR0AmxDataMask) != 0 || ExcludeAMXTileData(xsaveSize, tileDataOffset, tileDataSize) != xsaveSize)
        {
            return tileDataSize;
        }
        return 0;
    }

    /// <summary>The number of bytes of the extended state area that AMX uses.</summary>
    public ulong AMXExtendedStateSize()
    {
        if (!UseXsave())
        {
            return 0;
        }
        XsaveSizes h = HostXsave.Current;
        return AmxExtendedStateSize(HostXsave.Xcr0(), h.Size, h.TileDataOffset, h.TileDataSize);
    }

    /// <summary>The valid bits of XCR0, always without the AMX bits.</summary>
    public ulong ValidXCR0Mask()
    {
        if (!HasFeature(Feature.X86FeatureXSAVE))
        {
            return 0;
        }
        Out o = QueryFn(xSaveInfo);
        return ((ulong)o.Edx << 32 | o.Eax) & ~(XCR0AmxCfgMask | XCR0AmxDataMask);
    }

    /// <summary>Reports whether fs saves FP state with xsave.</summary>
    public bool UseXsave() => HasFeature(Feature.X86FeatureXSAVE) && HasFeature(Feature.X86FeatureOSXSAVE);

    /// <summary>Reports whether fs supports xsaveopt.</summary>
    public bool UseXsaveopt() => UseXsave() && HasFeature(Feature.X86FeatureXSAVEOPT);

    /// <summary>Reports whether fs supports xsavec.</summary>
    public bool UseXsavec() => UseXsaveopt() && HasFeature(Feature.X86FeatureXSAVEC);

    /// <summary>Reports whether fs supports the (RD|WR)(FS|GS)BASE instructions.</summary>
    public bool UseFSGSBASE() => HasFeature(Feature.X86FeatureFSGSBase) && (HwCap.HwCap2 & HWCAP2_FSGSBASE) != 0;

    /// <summary>HWCAPs are not supported on amd64.</summary>
    public ulong AllowedHWCap1() => 0;

    /// <summary>HWCAPs are not supported on amd64.</summary>
    public ulong AllowedHWCap2() => 0;

    /// <summary>Unsets features that should not be exposed to the guest workload.</summary>
    public FeatureSet UnsetFSGSBASE()
    {
        Static s = ToStatic();
        // If userspace uses WRGSBASE without the Sentry's knowledge, it would
        // corrupt the GS register used by Systrap for syscall patching.
        Feature.X86FeatureFSGSBase.Unset(s);
        return s.ToFeatureSet().WithHwCap(HwCap);
    }

    /// <summary>Converts the FeatureSet to a fixed (Static) set.</summary>
    public FeatureSet Fixed() => ToStatic().ToFeatureSet().WithHwCap(HwCap);

    /// <summary>
    /// Converts a FeatureSet to a Static function. Go iterates its feature map
    /// in random order; the port applies XSAVE last so that the XSAVE bit of
    /// the result always equals that of fs (see docs/port/divergences.md).
    /// </summary>
    public Static ToStatic()
    {
        var s = new Static();
        for (uint fn = 0; fn < Native.BasicCount; fn++)
        {
            if (Native.IsAllowedBasic(fn))
            {
                var @in = new In(fn);
                s[@in] = Query(@in);
            }
        }
        for (uint fn = 0; fn < Native.ExtendedCount; fn++)
        {
            if (Native.IsAllowedExtended(fn))
            {
                var @in = new In(fn + (uint)extendedStart);
                s[@in] = Query(@in);
            }
        }
        // Save all features (may be redundant).
        foreach (var e in AllFeatureInfo)
        {
            if (e.Feature != Feature.X86FeatureXSAVE)
            {
                e.Feature.SetIn(s, HasFeature(e.Feature));
            }
        }
        Feature.X86FeatureXSAVE.SetIn(s, HasFeature(Feature.X86FeatureXSAVE));
        // Processor Extended State Enumeration.
        for (uint i = 0; i < xSaveInfoNumLeaves; i++)
        {
            var @in = new In((uint)xSaveInfo, i);
            s[@in] = Query(@in);
        }
        // Save all cache information.
        Out fi = QueryFn(featureInfo);
        for (uint i = 0; i < fi.Ecx; i++)
        {
            var @in = new In((uint)intelDeterministicCacheParams, i);
            Out o = Query(@in);
            s[@in] = o;
            if ((CacheType)(o.Eax & 0xf) == CacheType.cacheNull)
            {
                break;
            }
        }
        return s;
    }

    /// <summary>
    /// Returns the intersection of features between fs and allowedFeatures.
    /// err is always null on amd64.
    /// </summary>
    public FeatureSet Intersect(IReadOnlySet<Feature> allowedFeatures, out Exception? err)
    {
        Static hs = ToStatic();
        // Only keep features inside allowedFeatures. XSAVE goes last, as in ToStatic.
        foreach (var e in AllFeatureInfo)
        {
            if (e.Feature != Feature.X86FeatureXSAVE)
            {
                RemoveUnallowed(hs, e.Feature, allowedFeatures);
            }
        }
        RemoveUnallowed(hs, Feature.X86FeatureXSAVE, allowedFeatures);
        err = null;
        return hs.ToFeatureSet();
    }

    private void RemoveUnallowed(Static hs, Feature f, IReadOnlySet<Feature> allowed)
    {
        if (HasFeature(f) && !allowed.Contains(f))
        {
            Log.Infof($"Removing CPU feature {f.Name()} as it is not allowed.");
            hs.Remove(f);
        }
    }

    /// <summary>
    /// Returns a copy of fs for guests that run with xcr0 in XCR0. CPUID leaf
    /// 0xD reports xcr0, the sub-leaves of other user components disappear,
    /// and every feature in hidden reads as absent.
    /// </summary>
    public FeatureSet RestrictXSAVE(ulong xcr0, params ReadOnlySpan<Feature> hidden)
    {
        Static s = ToStatic();
        foreach (Feature f in hidden)
        {
            s.Remove(f);
        }
        var @in = new In((uint)xSaveInfo);
        Out o = s[@in];
        o.Eax = (uint)xcr0;
        o.Edx = (uint)(xcr0 >> 32);
        s[@in] = o;
        for (uint i = 2; i < xSaveInfoNumLeaves; i++)
        {
            var sub = new In((uint)xSaveInfo, i);
            // ECX bit 0 marks a supervisor component, which XCR0 never names.
            if ((xcr0 & (1UL << (int)i)) == 0 && (s[sub].Ecx & 1) == 0)
            {
                s.Delete(sub);
            }
        }
        return s.ToFeatureSet().WithHwCap(HwCap);
    }

    // Common functions of cpuid.go.

    /// <summary>
    /// The features present in fs and absent in other, or null when there are
    /// none. This does not check for any kinds of incompatibility.
    /// </summary>
    public HashSet<Feature>? Subtract(FeatureSet other)
    {
        HashSet<Feature>? left = null;
        foreach (var e in AllFeatureInfo)
        {
            if (HasFeature(e.Feature) && !other.HasFeature(e.Feature))
            {
                (left ??= []).Add(e.Feature);
            }
        }
        return left;
    }

    /// <summary>The supported CPU flags as /proc/cpuinfo prints them.</summary>
    public string FlagString()
    {
        var sb = new StringBuilder(1024);
        foreach (long f in FeatureExtensions.Table.FlagOrder)
        {
            if (HasFeature((Feature)f) && FeatureExtensions.Table.ShouldAppear(f))
            {
                if (sb.Length > 0)
                {
                    sb.Append(' ');
                }
                sb.Append(FeatureExtensions.Table.Name(f));
            }
        }
        return sb.ToString();
    }

    /// <summary>The names of all features present in fs, in the order of AllFeatures.</summary>
    public string[] FeatureNames()
    {
        var names = new List<string>();
        foreach (long f in FeatureExtensions.Table.FlagOrder)
        {
            if (HasFeature((Feature)f))
            {
                names.Add(FeatureExtensions.Table.Name(f));
            }
        }
        return [.. names];
    }

    /// <summary>The features of fs as 32-bit blocks: feature f sets bit f%32 of block f/32.</summary>
    public uint[] FeatureMask()
    {
        var blocks = new uint[FeatureExtensions.Table.NumBlocks];
        foreach (var e in AllFeatureInfo)
        {
            if (HasFeature(e.Feature))
            {
                FeatureTable.SetBit(blocks, (long)e.Feature);
            }
        }
        return blocks;
    }

    /// <summary>The feature mask as comma-separated "0x%08x" blocks.</summary>
    public string FeatureMaskString() => FeatureTable.FormatMask(FeatureMask());

    /// <summary>Returns null if fs is a subset of the host feature set.</summary>
    public IncompatibleException? CheckHostCompatible() => CheckCompatible(Cpuid.HostFeatureSet());

    internal IncompatibleException? CheckCompatible(FeatureSet hfs)
    {
        HashSet<Feature>? diff = Subtract(hfs);
        if (diff is not null)
        {
            // Ignore features that do not affect user-mode execution.
            diff.Remove(Feature.X86FeatureVMX);
            diff.Remove(Feature.X86FeatureSVM);
            if (diff.Count > 0)
            {
                return new IncompatibleException("missing features: " + FeatureExtensions.Table.FormatFeatureMap(diff.Select(static f => (long)f)));
            }
        }
        // The size of a cache line must match, as it is critical to correctly
        // utilizing CLFLUSH.
        uint fsCache = CacheLine();
        uint hostCache = hfs.CacheLine();
        if (fsCache != hostCache)
        {
            return new IncompatibleException($"CPU cache line size {fsCache} incompatible with host cache line size {hostCache}");
        }
        return null;
    }

    // Checkpoint encoding of Function (saveFunction and loadFunction).

    /// <summary>Saves the function as a version byte and a marshaled Static.</summary>
    internal byte[]? SaveFunction()
    {
        if (Function is null)
        {
            return null;
        }
        if (Function is not Static s)
        {
            s = ToStatic();
            s.Normalize();
        }
        return s.AppendMarshal([1]);
    }

    /// <summary>The checkpoint state (Go saveFunction and hwCap).</summary>
    public (byte[]? Function, ulong HwCap1, ulong HwCap2) SaveState() => (SaveFunction(), HwCap.HwCap1, HwCap.HwCap2);

    /// <summary>Restores a feature set saved by <see cref="SaveState"/>.</summary>
    public static FeatureSet FromState(ReadOnlySpan<byte> function, ulong hwCap1, ulong hwCap2) =>
        LoadFunction(function).WithHwCap(new HwCap(hwCap1, hwCap2));

    /// <summary>Loads a function saved by <see cref="SaveFunction"/>. Throws where Go panics.</summary>
    internal static FeatureSet LoadFunction(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            return default;
        }
        if (b[0] != 1)
        {
            throw new InvalidOperationException($"unsupported CPUID function encoding version {b[0]}");
        }
        Static s = Static.Unmarshal(b[1..], out string? err) ?? throw new InvalidOperationException(err);
        s.Normalize();
        return new FeatureSet(s);
    }
}
