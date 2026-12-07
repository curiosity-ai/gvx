// Port of the file-mode constants in pkg/abi/linux/file.go.

namespace Gvx.Abi;

public static partial class Linux
{
    public const ushort S_IFMT = 0xF000;   // 0170000
    public const ushort S_IFSOCK = 0xC000; // 0140000
    public const ushort S_IFLNK = 0xA000;  // 0120000
    public const ushort S_IFREG = 0x8000;  // 0100000
    public const ushort S_IFBLK = 0x6000;  // 060000
    public const ushort S_IFDIR = 0x4000;  // 040000
    public const ushort S_IFCHR = 0x2000;  // 020000
    public const ushort S_IFIFO = 0x1000;  // 010000

    public const ushort FileTypeMask = S_IFMT;
}
