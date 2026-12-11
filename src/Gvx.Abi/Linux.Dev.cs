// Port of pkg/abi/linux/dev.go (device ID encoding).

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Encodes a device number the way Linux encodes a 32-bit dev_t.</summary>
    public static uint MakeDeviceID(ushort major, uint minor) =>
        (minor & 0xff) | (((uint)major & 0xfff) << 8) | ((minor >> 8) << 20);

    /// <summary>Decodes a 32-bit dev_t into major and minor numbers.</summary>
    public static (ushort Major, uint Minor) DecodeDeviceID(uint rdev) =>
        ((ushort)((rdev >> 8) & 0xfff), (rdev & 0xff) | ((rdev >> 20) << 8));
}
