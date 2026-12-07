// Port of the interrupt maps of pkg/abi/tpu/tpu.go. Constants are generated.

using System.Collections.Frozen;

namespace Gvx.Abi.Tpu;

public static partial class Tpu
{
    // The TPU V4lite offsets; TPU V4 adds eight more in BAR 2.
    private static readonly ulong[] s_v4liteBar2 =
    [
        0x19b0020, 0x19b0000, 0x19b0008, 0x19b0010, 0x19b0018,
        0x1ab0020, 0x1ab0000, 0x1ab0008, 0x1ab0010, 0x1ab0018,
        0x4720000,
        0x1bb0000, 0x1bb0008, 0x1bb0010, 0x1bb0018,
        0x90000, 0xb0000, 0xd0000, 0xf0000, 0x110000, 0x130000, 0x150000, 0x170000,
        0x190000, 0x1b0000, 0x1d0000, 0x1f0000, 0x210000, 0x230000, 0x250000, 0x270000,
        0x290000, 0x2b0000, 0x2d0000, 0x2f0000, 0x310000,
        0x4720018,
    ];

    private static readonly ulong[] s_v4Extra =
    [
        0x15b0008, 0x15b0000, 0x16b0008, 0x16b0000, 0x17b0008, 0x17b0000, 0x18b0008, 0x18b0000,
    ];

    /// <summary>Maps TPU V4 BAR indices to their valid interrupt register offsets.</summary>
    public static readonly FrozenDictionary<ulong, FrozenSet<ulong>> TPUV4InterruptsMap = new Dictionary<ulong, FrozenSet<ulong>>
    {
        [2] = s_v4Extra.Concat(s_v4liteBar2).ToFrozenSet(),
    }.ToFrozenDictionary();

    /// <summary>Maps TPU V4lite BAR indices to their valid interrupt register offsets.</summary>
    public static readonly FrozenDictionary<ulong, FrozenSet<ulong>> TPUV4liteInterruptsMap = new Dictionary<ulong, FrozenSet<ulong>>
    {
        [2] = s_v4liteBar2.ToFrozenSet(),
    }.ToFrozenDictionary();
}
