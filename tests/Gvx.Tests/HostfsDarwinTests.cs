// Pins the macOS backend of pkg/sentry/fsimpl/hostfs that Linux can check:
// tests/golden/hostfsdarwin/layout.txt (oracle/golden_hostfsdarwin.go) holds
// the darwin record layouts and constants of internal/xsys/unix and the
// darwin constants of hostfs. The decoders run over records built from that
// layout.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Tests;

public class HostfsDarwinTests
{
    private static readonly Dictionary<string, string> s_layout = Load();

    private static Dictionary<string, string> Load()
    {
        var d = new Dictionary<string, string>();
        foreach (string line in Golden.Lines("hostfsdarwin", "layout.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "field":
                    d[$"{f[1]} {f[2]}.{f[3]}"] = f[4] + " " + f[5];
                    break;
                case "size":
                    d[$"{f[1]} sizeof {f[2]}"] = f[3];
                    break;
                case "const":
                    d[$"{f[1]} {f[2]}"] = f[3];
                    break;
            }
        }
        return d;
    }

    private static int Off(string goarch, string field) => int.Parse(s_layout[$"{goarch} {field}"].Split(' ')[0], CultureInfo.InvariantCulture);

    private static long Const(string goarch, string name) => long.Parse(s_layout[$"{goarch} {name}"], CultureInfo.InvariantCulture);

    public static TheoryData<string> Arches => new("amd64", "arm64");

    [Theory]
    [MemberData(nameof(Arches))]
    public void LayoutMatchesGo(string a)
    {
        Assert.Equal(DarwinLayout.StatDev, Off(a, "darwinRawStat_t.Dev"));
        Assert.Equal(DarwinLayout.StatMode, Off(a, "darwinRawStat_t.Mode"));
        Assert.Equal(DarwinLayout.StatNlink, Off(a, "darwinRawStat_t.Nlink"));
        Assert.Equal(DarwinLayout.StatIno, Off(a, "darwinRawStat_t.Ino"));
        Assert.Equal(DarwinLayout.StatUid, Off(a, "darwinRawStat_t.Uid"));
        Assert.Equal(DarwinLayout.StatGid, Off(a, "darwinRawStat_t.Gid"));
        Assert.Equal(DarwinLayout.StatAtim, Off(a, "darwinRawStat_t.Atim"));
        Assert.Equal(DarwinLayout.StatMtim, Off(a, "darwinRawStat_t.Mtim"));
        Assert.Equal(DarwinLayout.StatCtim, Off(a, "darwinRawStat_t.Ctim"));
        Assert.Equal(DarwinLayout.StatBtim, Off(a, "darwinRawStat_t.Btim"));
        Assert.Equal(DarwinLayout.StatSize, Off(a, "darwinRawStat_t.Size"));
        Assert.Equal(DarwinLayout.StatBlocks, Off(a, "darwinRawStat_t.Blocks"));
        Assert.Equal(DarwinLayout.StatBytes, (int)Const(a, "sizeof darwinRawStat_t"));
        Assert.Equal(Gvx.Interop.DarwinFs.StatSize, DarwinLayout.StatBytes);
        Assert.Equal(DarwinLayout.StatfsBsize, Off(a, "Statfs_t.Bsize"));
        Assert.Equal(DarwinLayout.StatfsBlocks, Off(a, "Statfs_t.Blocks"));
        Assert.Equal(DarwinLayout.StatfsBfree, Off(a, "Statfs_t.Bfree"));
        Assert.Equal(DarwinLayout.StatfsBavail, Off(a, "Statfs_t.Bavail"));
        Assert.Equal(DarwinLayout.StatfsFiles, Off(a, "Statfs_t.Files"));
        Assert.Equal(DarwinLayout.StatfsFfree, Off(a, "Statfs_t.Ffree"));
        Assert.Equal($"{DarwinLayout.StatfsFstypename} {DarwinLayout.StatfsFstypenameLen}", s_layout[$"{a} Statfs_t.Fstypename"]);
        Assert.Equal(DarwinLayout.StatfsBytes, (int)Const(a, "sizeof Statfs_t"));
        Assert.Equal(Gvx.Interop.DarwinFs.StatfsSize, DarwinLayout.StatfsBytes);
        Assert.Equal(DarwinLayout.DirentIno, Off(a, "Dirent.Ino"));
        Assert.Equal(DarwinLayout.DirentReclen, Off(a, "Dirent.Reclen"));
        Assert.Equal(DarwinLayout.DirentType, Off(a, "Dirent.Type"));
        Assert.Equal(DarwinLayout.DirentName, Off(a, "Dirent.Name"));
        Assert.Equal(DarwinLayout.DirentBytes, (int)Const(a, "sizeof Dirent"));
        Assert.Equal(Gvx.Interop.DarwinFs.DirentSize, DarwinLayout.DirentBytes);
        // DarwinFs.Preallocate fills an fstore_t of flags, posmode, offset, length, and bytesalloc.
        Assert.Equal("0 4", s_layout[$"{a} Fstore_t.Flags"]);
        Assert.Equal("4 4", s_layout[$"{a} Fstore_t.Posmode"]);
        Assert.Equal("16 8", s_layout[$"{a} Fstore_t.Length"]);
        Assert.Equal(32, (int)Const(a, "sizeof Fstore_t"));
        Assert.Equal(16, (int)Const(a, "sizeof Timespec"));
        // KqBackend passes Gvx.Interop.KeventT arrays to kevent(2).
        Assert.Equal("0 8", s_layout[$"{a} Kevent_t.Ident"]);
        Assert.Equal("8 2", s_layout[$"{a} Kevent_t.Filter"]);
        Assert.Equal("10 2", s_layout[$"{a} Kevent_t.Flags"]);
        Assert.Equal("12 4", s_layout[$"{a} Kevent_t.Fflags"]);
        Assert.Equal("16 8", s_layout[$"{a} Kevent_t.Data"]);
        Assert.Equal("24 8", s_layout[$"{a} Kevent_t.Udata"]);
        Assert.Equal(DarwinLayout.KeventBytes, (int)Const(a, "sizeof Kevent_t"));
        Assert.Equal(DarwinLayout.KeventBytes, System.Runtime.CompilerServices.Unsafe.SizeOf<Gvx.Interop.KeventT>());
        Assert.Equal(8, (int)System.Runtime.InteropServices.Marshal.OffsetOf<Gvx.Interop.KeventT>(nameof(Gvx.Interop.KeventT.Filter)));
        Assert.Equal(12, (int)System.Runtime.InteropServices.Marshal.OffsetOf<Gvx.Interop.KeventT>(nameof(Gvx.Interop.KeventT.Fflags)));
        Assert.Equal(24, (int)System.Runtime.InteropServices.Marshal.OffsetOf<Gvx.Interop.KeventT>(nameof(Gvx.Interop.KeventT.Udata)));
    }

    [Theory]
    [MemberData(nameof(Arches))]
    public void ConstantsMatchGo(string a)
    {
        (string Name, long Value)[] want =
        [
            ("O_NONBLOCK", DarwinLayout.O_NONBLOCK), ("O_APPEND", DarwinLayout.O_APPEND), ("O_CREAT", DarwinLayout.O_CREAT),
            ("O_TRUNC", DarwinLayout.O_TRUNC), ("O_EXCL", DarwinLayout.O_EXCL), ("O_NOFOLLOW", DarwinLayout.O_NOFOLLOW),
            ("O_DIRECTORY", DarwinLayout.O_DIRECTORY), ("O_CLOEXEC", DarwinLayout.O_CLOEXEC), ("O_SYMLINK", DarwinLayout.O_SYMLINK),
            ("O_RDONLY", HostRoot.O_RDONLY), ("O_WRONLY", HostRoot.O_WRONLY), ("O_RDWR", HostRoot.O_RDWR), ("O_ACCMODE", HostRoot.O_ACCMODE),
            ("AT_FDCWD", DarwinLayout.AT_FDCWD), ("AT_SYMLINK_NOFOLLOW", DarwinLayout.AT_SYMLINK_NOFOLLOW),
            ("AT_REMOVEDIR", DarwinLayout.AT_REMOVEDIR), ("UTIME_OMIT", DarwinLayout.UTIME_OMIT),
            ("RENAME_SWAP", DarwinLayout.RENAME_SWAP), ("RENAME_EXCL", DarwinLayout.RENAME_EXCL),
            ("F_SETFL", 4), ("F_FULLFSYNC", DarwinLayout.F_FULLFSYNC), ("F_PREALLOCATE", DarwinLayout.F_PREALLOCATE),
            ("F_ALLOCATECONTIG", DarwinLayout.F_ALLOCATECONTIG), ("F_ALLOCATEALL", DarwinLayout.F_ALLOCATEALL),
            ("F_PEOFPOSMODE", DarwinLayout.F_PEOFPOSMODE), ("F_PUNCHHOLE", 0x63),
            ("RLIMIT_NOFILE", DarwinLayout.RLIMIT_NOFILE), ("LOCK_SH", 1), ("LOCK_EX", 2), ("LOCK_NB", 4), ("LOCK_UN", 8),
            ("DT_UNKNOWN", 0), ("DT_REG", 8), ("DT_DIR", 4), ("DT_LNK", 10),
            ("S_IFMT", 0xF000), ("S_IFREG", 0x8000), ("S_IFDIR", 0x4000), ("S_IFLNK", 0xA000),
            ("EINTR", 4), ("ENOTSUP", DarwinLayout.ENOTSUP), ("ELOOP", 62), ("ENOTDIR", 20), ("EINVAL", 22),
            ("hostfs.pcCaseSensitive", DarwinLayout.PcCaseSensitive),
            ("hostfs.darwinMaxSymlinkTargetLen", DarwinLayout.MaxSymlinkTargetLen),
            ("hostfs.direntBufferSize", DarwinLayout.DirentBufferSize),
            ("O_EVTONLY", DarwinLayout.O_EVTONLY),
            ("EVFILT_VNODE", DarwinLayout.EVFILT_VNODE), ("EVFILT_USER", DarwinLayout.EVFILT_USER),
            ("EV_ADD", DarwinLayout.EV_ADD), ("EV_ENABLE", DarwinLayout.EV_ENABLE), ("EV_CLEAR", DarwinLayout.EV_CLEAR),
            ("NOTE_TRIGGER", DarwinLayout.NOTE_TRIGGER), ("NOTE_DELETE", DarwinLayout.NOTE_DELETE),
            ("NOTE_WRITE", DarwinLayout.NOTE_WRITE), ("NOTE_EXTEND", DarwinLayout.NOTE_EXTEND),
            ("NOTE_ATTRIB", DarwinLayout.NOTE_ATTRIB), ("NOTE_LINK", DarwinLayout.NOTE_LINK),
            ("NOTE_RENAME", DarwinLayout.NOTE_RENAME), ("NOTE_REVOKE", DarwinLayout.NOTE_REVOKE),
            ("F_SETFD", DarwinLayout.F_SETFD), ("FD_CLOEXEC", DarwinLayout.FD_CLOEXEC),
            ("hostfs.kqueueMaxChildren", KqBackend.KqueueMaxChildren),
            ("hostfs.kqueueMaxRegistrations", KqBackend.KqueueMaxRegistrations),
            ("hostfs.watchBackendDescriptors", KqBackend.WatchBackendDescriptors),
            ("hostfs.vnodeNotes", KqBackend.VnodeNotes), ("hostfs.wakeIdent", (long)KqBackend.WakeIdent),
        ];
        foreach ((string name, long value) in want)
        {
            Assert.True(Const(a, name) == value, $"{name}: Go {Const(a, name)}, C# {value}");
        }
        Assert.Equal("false", s_layout[$"{a} hostfs.keysCarryBirthTime"]);
        Assert.Equal("false", s_layout[$"{a} hostfs.tmpfileUnlinkAtOnce"]);
        // The errnos that inode_unix.go maps through ELOOP, ENOTSUP, and EOPNOTSUPP.
        Assert.Equal(Gvx.Errors.Errno.ELOOP, Gvx.Host.HostErrno.FromDarwin(62));
        Assert.Equal(Gvx.Errors.Errno.EOPNOTSUPP, Gvx.Host.HostErrno.FromDarwin((int)Const(a, "ENOTSUP")));
        Assert.Equal(Gvx.Errors.Errno.EOPNOTSUPP, Gvx.Host.HostErrno.FromDarwin((int)Const(a, "EOPNOTSUPP")));
    }

    [Fact]
    public void OpenFlagsTranslate()
    {
        Assert.Equal(DarwinLayout.O_CREAT | DarwinLayout.O_EXCL | 2, DarwinLayout.OpenFlags(0x40 | 0x80 | 2));
        Assert.Equal(DarwinLayout.O_TRUNC | DarwinLayout.O_APPEND | 1, DarwinLayout.OpenFlags(0x200 | 0x400 | 1));
    }

    [Fact]
    public void StatDecodes()
    {
        byte[] st = new byte[DarwinLayout.StatBytes];
        BinaryPrimitives.WriteInt32LittleEndian(st.AsSpan(DarwinLayout.StatDev), unchecked((int)0x8100_0004));
        BinaryPrimitives.WriteUInt16LittleEndian(st.AsSpan(DarwinLayout.StatMode), 0xA1ED);
        BinaryPrimitives.WriteUInt16LittleEndian(st.AsSpan(DarwinLayout.StatNlink), 3);
        BinaryPrimitives.WriteUInt64LittleEndian(st.AsSpan(DarwinLayout.StatIno), 77);
        BinaryPrimitives.WriteUInt32LittleEndian(st.AsSpan(DarwinLayout.StatUid), 501);
        BinaryPrimitives.WriteUInt32LittleEndian(st.AsSpan(DarwinLayout.StatGid), 20);
        BinaryPrimitives.WriteInt64LittleEndian(st.AsSpan(DarwinLayout.StatMtim), 5);
        BinaryPrimitives.WriteInt64LittleEndian(st.AsSpan(DarwinLayout.StatMtim + 8), 6);
        BinaryPrimitives.WriteInt64LittleEndian(st.AsSpan(DarwinLayout.StatBtim), 1);
        BinaryPrimitives.WriteInt64LittleEndian(st.AsSpan(DarwinLayout.StatSize), 1234);
        BinaryPrimitives.WriteInt64LittleEndian(st.AsSpan(DarwinLayout.StatBlocks), 8);
        HostInfo info = DarwinLayout.StatToHostInfo(st);
        Assert.Equal(HostKind.Symlink, info.Kind);
        // copyDarwinRawStat widens the device without a sign.
        Assert.Equal(new HostID(0x8100_0004, 77), info.Id);
        Assert.Equal(new FileKey(0x8100_0004, 77, 0, 0), info.Fid);
        Assert.True(info.FidOK);
        Assert.Equal(0x1EDu, info.Perm);
        Assert.Equal(3u, info.Nlink);
        Assert.Equal(501u, info.Uid);
        Assert.Equal(20u, info.Gid);
        Assert.Equal(5_000_000_006L, info.Mtime);
        Assert.Equal(1_000_000_000L, info.Btime);
        Assert.Equal(1234, info.Size);
        Assert.Equal(8, info.Blocks);
        BinaryPrimitives.WriteUInt64LittleEndian(st.AsSpan(DarwinLayout.StatIno), 0);
        Assert.False(DarwinLayout.StatToHostInfo(st).FidOK);
    }

    [Fact]
    public void StatfsAndDirentDecode()
    {
        byte[] sf = new byte[DarwinLayout.StatfsBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(sf.AsSpan(DarwinLayout.StatfsBsize), 4096);
        BinaryPrimitives.WriteUInt64LittleEndian(sf.AsSpan(DarwinLayout.StatfsBlocks), 100);
        BinaryPrimitives.WriteUInt64LittleEndian(sf.AsSpan(DarwinLayout.StatfsBfree), 50);
        BinaryPrimitives.WriteUInt64LittleEndian(sf.AsSpan(DarwinLayout.StatfsBavail), 40);
        BinaryPrimitives.WriteUInt64LittleEndian(sf.AsSpan(DarwinLayout.StatfsFiles), 9);
        BinaryPrimitives.WriteUInt64LittleEndian(sf.AsSpan(DarwinLayout.StatfsFfree), 7);
        "apfs"u8.CopyTo(sf.AsSpan(DarwinLayout.StatfsFstypename));
        Assert.Equal(new HostVolume(4096, 100, 50, 40, 9, 7), DarwinLayout.StatfsToVolume(sf));
        Assert.Equal("apfs", DarwinLayout.FsTypeName(sf));

        byte[] d = new byte[DarwinLayout.DirentBytes];
        BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(DarwinLayout.DirentIno), 42);
        BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(DarwinLayout.DirentReclen), 32);
        d[DarwinLayout.DirentType] = 8;
        "ab\0"u8.CopyTo(d.AsSpan(DarwinLayout.DirentName));
        Assert.True(DarwinLayout.ParseDirent(d, out ulong ino, out byte typ, out ReadOnlySpan<byte> name));
        Assert.Equal(42ul, ino);
        Assert.Equal(8, typ);
        Assert.True(name.SequenceEqual("ab"u8));
        "..\0"u8.CopyTo(d.AsSpan(DarwinLayout.DirentName));
        Assert.False(DarwinLayout.ParseDirent(d, out _, out _, out _));
        BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(DarwinLayout.DirentIno), 0);
        "x\0"u8.CopyTo(d.AsSpan(DarwinLayout.DirentName));
        Assert.False(DarwinLayout.ParseDirent(d, out _, out _, out _));
    }

    [Fact]
    public void VolumeTrustAdmitsApfsOnly()
    {
        int calls = 0;
        var v = new VolumeTrust(1, fd =>
        {
            calls++;
            return fd switch
            {
                10 => ("apfs", Gvx.Errors.Errno.NOERRNO),
                11 => ("msdos", Gvx.Errors.Errno.NOERRNO),
                _ => ("", Gvx.Errors.Errno.EIO),
            };
        });
        Assert.True(v.Trusts(1, -1));
        Assert.False(v.Trusts(2, -1));
        Assert.False(v.Trusts(2, 12));
        Assert.False(v.Known(2, out _));
        Assert.True(v.Trusts(2, 10));
        Assert.True(v.Known(2, out bool t2) && t2);
        Assert.False(v.Trusts(3, 11));
        Assert.True(v.Known(3, out bool t3) && !t3);
        Assert.Equal(3, calls);
    }
}
