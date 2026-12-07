// Port of pkg/abi/linux/file.go (FileMode methods and dirent type tables).

using System.Globalization;

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Names of dirent types.</summary>
    public static readonly ValueSet DirentType = new()
    {
        { DT_UNKNOWN, "DT_UNKNOWN" },
        { DT_FIFO, "DT_FIFO" },
        { DT_CHR, "DT_CHR" },
        { DT_DIR, "DT_DIR" },
        { DT_BLK, "DT_BLK" },
        { DT_REG, "DT_REG" },
        { DT_LNK, "DT_LNK" },
        { DT_SOCK, "DT_SOCK" },
        { DT_WHT, "DT_WHT" },
    };

    private static ReadOnlySpan<byte> DirentTypeByFileType =>
        [DT_UNKNOWN, DT_REG, DT_DIR, DT_CHR, DT_BLK, DT_FIFO, DT_SOCK, DT_LNK];

    internal static readonly FlagSet ModeExtraBitsSet = new()
    {
        { ModeSetUID, "S_ISUID" },
        { ModeSetGID, "S_ISGID" },
        { ModeSticky, "S_ISVTX" },
    };

    internal static readonly ValueSet FileTypeSet = new()
    {
        { ModeSocket, "S_IFSOCK" },
        { ModeSymlink, "S_IFLINK" },
        { ModeRegular, "S_IFREG" },
        { ModeBlockDevice, "S_IFBLK" },
        { ModeDirectory, "S_IFDIR" },
        { ModeCharacterDevice, "S_IFCHR" },
        { ModeNamedPipe, "S_IFIFO" },
    };

    /// <summary>Converts an FT_* file type to a DT_* dirent type.</summary>
    public static byte FileTypeToDirentType(byte filetype) =>
        filetype >= FT_MAX ? (byte)DT_UNKNOWN : DirentTypeByFileType[filetype];
}

public readonly partial record struct FileMode
{
    /// <summary>Returns the permission bits.</summary>
    public FileMode Permissions() => new((ushort)(Value & Linux.PermissionsMask));

    /// <summary>Returns the file type bits.</summary>
    public FileMode FileType() => new((ushort)(Value & Linux.FileTypeMask));

    /// <summary>Returns the setuid, setgid, and sticky bits.</summary>
    public FileMode ExtraBits() => new((ushort)(Value & ~(Linux.PermissionsMask | Linux.FileTypeMask)));

    /// <summary>Reports whether the mode is a directory.</summary>
    public bool IsDir() => FileType().Value == Linux.S_IFDIR;

    /// <summary>Reports whether the mode is a device, pipe, or socket.</summary>
    public bool IsSpecialFile() => FileType().Value switch
    {
        Linux.ModeCharacterDevice or Linux.ModeBlockDevice or Linux.ModeNamedPipe or Linux.ModeSocket => true,
        _ => false,
    };

    /// <summary>Formats the mode as Go does, for example S_IFREG|S_ISUID|0o755.</summary>
    public override string ToString()
    {
        string s = "";
        ushort ft = FileType().Value;
        if (ft != 0)
        {
            s = Linux.FileTypeSet.Parse(ft) + "|";
        }
        ushort eb = ExtraBits().Value;
        if (eb != 0)
        {
            s += Linux.ModeExtraBitsSet.Parse(eb) + "|";
        }
        return s + "0o" + Convert.ToString(Permissions().Value, 8);
    }

    /// <summary>Returns the DT_* dirent type of the mode.</summary>
    public byte DirentType() => FileType().Value switch
    {
        Linux.ModeSocket => Linux.DT_SOCK,
        Linux.ModeSymlink => Linux.DT_LNK,
        Linux.ModeRegular => Linux.DT_REG,
        Linux.ModeBlockDevice => Linux.DT_BLK,
        Linux.ModeDirectory => Linux.DT_DIR,
        Linux.ModeCharacterDevice => Linux.DT_CHR,
        Linux.ModeNamedPipe => Linux.DT_FIFO,
        _ => Linux.DT_UNKNOWN,
    };
}
