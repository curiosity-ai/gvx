// Tests runsc/gofer/fs, its filter and extension packages, and
// runsc/gofer/filter against oracle/golden_goferfs.go and
// oracle/goferfs_golden_test.go.

using System.Buffers.Binary;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Runsc;
using Gvx.Runsc.Gofer.Fs;
using Gvx.Runsc.Gofer.Fs.Extension;
using Gvx.Runsc.Gofer.Fs.Filter.Config;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Unet;
using FilterConfig = Gvx.Runsc.Gofer.Fs.Filter.Config.Config;
using FsFilter = Gvx.Runsc.Gofer.Fs.Filter.Filter;
using GoferConfig = Gvx.Runsc.Gofer.Fs.Config;
using GoferFilter = Gvx.Runsc.Gofer.Filter.Filter;
using GoferFs = Gvx.Runsc.Gofer.Fs.Fs;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Tests;

public class GoferFsGoldenTests
{
    private static string Words(IEnumerable<uint> ws) => string.Join(",", ws.Select(w => w.ToString("x8", CultureInfo.InvariantCulture)));

    private static string Insns(IReadOnlyList<Gvx.Bpf.Instruction> insns) =>
        $"{insns.Count} {string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"))}";

    /// <summary>The seccomp programs match Go's byte for byte.</summary>
    [Fact]
    public void Filters()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        var o = new List<string>();
        for (var a = HostFSAccess.None; a <= HostFSAccess.ReadWrite + 1; a++)
        {
            o.Add($"access {(long)a} {a.String()}");
        }
        foreach (var opt in new Options[]
        {
            default,
            new() { UDSOpenEnabled = true, ProfileEnabled = true, HostFS = HostFSAccess.ReadOnly },
            new() { UDSCreateEnabled = true, CgoEnabled = true, HostFS = HostFSAccess.ReadWrite },
            new() { ExtraRules = [new SyscallRules()] },
        })
        {
            string[] ws = opt.Warnings();
            string warnings = ws.Length > 0 ? string.Join("|", ws).Replace(' ', '_') : "-";
            o.Add($"key {opt.ConfigKey().Replace(' ', ',')} {warnings}");
        }
        foreach (var p in FilterConfig.PrecompiledPrograms())
        {
            string name = p.Name.Replace(' ', ',');
            o.Add($"pre {name} {string.Join(",", p.VarOffsets.Keys.Order(StringComparer.Ordinal))} {Words(p.Bytecode32)}");
            var vars = new Values();
            vars.SetUint64(GoferFilter.SelfPIDVarName, 4242);
            if (p.VarOffsets.ContainsKey("proc_self_fd"))
            {
                vars["proc_self_fd"] = 7;
            }
            o.Add($"render {name} {Insns(p.RenderInstructions(vars))}");
        }
        foreach (var (name, rules) in new[]
        {
            ("selfpid", GoferFilter.SelfPIDFilters(4242)),
            ("cgo", GoferFilter.CgoFilters()),
            ("profile", GoferFilter.ProfileFilters()),
        })
        {
            var prog = new SeccompProgram { RuleSets = [new RuleSet { Rules = rules, Action = SeccompAction.Allow }] };
            o.Add($"rules {name} {Insns(prog.Build(out _))}");
        }
        o.Add($"instrumentation {GoferFilter.InstrumentationFilters().Size()}");
        o.Add($"precompiled {FsFilter.ListPrecompiled().Length} {(FsFilter.PrecompilationDisabledAtBuildTime ? "true" : "false")}");
        o.Add($"vendor {GoText.Quote(PrecompiledSeccomp.Key(FsFilter.HostVendorSyscalls()))}");
        Assert.Equal(Golden.Lines("goferfs", "filters.txt"), o);
    }

    /// <summary>Every syscall number the filters name matches internal/xsys/unix for this architecture.</summary>
    [Fact]
    public void Sysnos()
    {
        bool x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
        int checkedCount = 0;
        foreach (string line in Golden.Lines("goferfs", "sysno.txt"))
        {
            string[] f = line.Split(' ');
            long want = long.Parse(x64 ? f[1] : f[2], CultureInfo.InvariantCulture);
            if (f[0] == "FSTATAT")
            {
                // The arm64 name of NEWFSTATAT.
                Assert.Equal(x64 ? -1 : Gvx.Host.Sysno.Newfstatat, want);
                continue;
            }
            string name = string.Concat(f[0].ToLowerInvariant().Split('_').Select(w => char.ToUpperInvariant(w[0]) + w[1..]));
            var field = typeof(Gvx.Host.Sysno).GetField(name, BindingFlags.Public | BindingFlags.Static);
            Assert.True(field is not null, $"Sysno.{name} is missing");
            Assert.True(want == (long)field.GetValue(null)!, $"Sysno.{name}: go {want} cs {field.GetValue(null)}");
            checkedCount++;
        }
        Assert.True(checkedCount > 80);
    }

    /// <summary>Rewrites host-dependent response fields; twin of goferfsNormalizer in the oracle.</summary>
    private sealed class Normalizer
    {
        private readonly Dictionary<ulong, ulong> _inos = [];

        private ulong Ino(ulong i)
        {
            if (!_inos.TryGetValue(i, out ulong n))
            {
                n = (ulong)_inos.Count + 1;
                _inos[i] = n;
            }
            return n;
        }

        private static void Time(ref StatxTimestamp t)
        {
            if (t.Sec >= 1 << 20 || t.Sec < 0)
            {
                t = new StatxTimestamp { Sec = 1700000000 };
            }
        }

        private void Stat(Span<byte> b)
        {
            var s = default(Statx);
            s.UnmarshalUnsafe(b);
            s.Ino = Ino(s.Ino);
            s.Mask &= Gvx.Abi.Linux.STATX_BASIC_STATS | Gvx.Abi.Linux.STATX_BTIME;
            s.DevMajor = 0;
            s.DevMinor = 1;
            Time(ref s.Atime);
            Time(ref s.Btime);
            Time(ref s.Ctime);
            Time(ref s.Mtime);
            s.Blksize = 4096;
            s.Blocks = 0;
            if ((s.Mode & Gvx.Abi.Linux.S_IFMT) == Gvx.Abi.Linux.S_IFDIR)
            {
                s.Size = 4096;
            }
            s.MarshalUnsafe(b);
        }

        public void Fix(MID mid, Span<byte> p)
        {
            switch (mid)
            {
                case MID.Mount:
                case MID.OpenCreateAt:
                case MID.MkdirAt:
                case MID.MknodAt:
                case MID.SymlinkAt:
                case MID.LinkAt:
                case MID.BindAt:
                    // Each starts with an Inode: an FDID, then the Statx.
                    Stat(p[8..]);
                    break;
                case MID.FStat:
                    Stat(p);
                    break;
                case MID.Walk:
                {
                    int n = BinaryPrimitives.ReadUInt16LittleEndian(p[1..]);
                    for (int i = 0; i < n; i++)
                    {
                        Stat(p[(3 + i * Inode.EncodedSize + 8)..]);
                    }
                    break;
                }
                case MID.WalkStat:
                {
                    int n = BinaryPrimitives.ReadUInt16LittleEndian(p);
                    for (int i = 0; i < n; i++)
                    {
                        Stat(p[(2 + i * Statx.EncodedSize)..]);
                    }
                    break;
                }
                case MID.FStatFS:
                {
                    var s = default(StatFS);
                    s.UnmarshalUnsafe(p);
                    new StatFS { Type = 0x1021994, BlockSize = 4096, Blocks = 1000, BlocksFree = 500, BlocksAvailable = 400, Files = 100, FilesFree = 50, NameLength = s.NameLength }.MarshalUnsafe(p);
                    break;
                }
                case MID.Getdents64:
                {
                    var r = default(Getdents64Resp);
                    Assert.True(r.CheckedUnmarshal(p, out _));
                    var ds = r.Dirents ?? [];
                    Array.Sort(ds, (x, y) => x.Name.Bytes.AsSpan().SequenceCompareTo(y.Name.Bytes));
                    for (int i = 0; i < ds.Length; i++)
                    {
                        ds[i].Ino = Ino(ds[i].Ino);
                        ds[i].Off = (ulong)(i + 1);
                        if (ds[i].DevMinor != 0 || ds[i].DevMajor != 0)
                        {
                            ds[i].DevMinor = 1;
                            ds[i].DevMajor = 0;
                        }
                    }
                    r.MarshalBytes(p);
                    break;
                }
            }
        }
    }

    private static byte[]? ReadMsg(Socket s, int wantFDs, out int[] fds)
    {
        var hdr = new byte[8];
        if (SockCommunicator.ReadFrom(s, hdr, wantFDs, out fds) != Errno.NOERRNO)
        {
            return null;
        }
        var msg = new byte[8 + BinaryPrimitives.ReadUInt32LittleEndian(hdr)];
        hdr.CopyTo(msg, 0);
        if (msg.Length > 8 && SockCommunicator.ReadFrom(s, msg.AsSpan(8), 0, out _) != Errno.NOERRNO)
        {
            return null;
        }
        return msg;
    }

    private static byte[] CPath(string p) => Encoding.UTF8.GetBytes(p + "\0");

    private static uint Octal(string s) => Convert.ToUInt32(s, 8);

    private static void Check(long r, string what) => Assert.True(r >= 0, $"{what}: errno {-r}");

    /// <summary>Builds the oracle's tree from the mk lines (goferfsBuildTree).</summary>
    private static void BuildTree(string root, string[] e)
    {
        string p = e[1] == "." ? root : Path.Combine(root, e[1]);
        byte[] cp = CPath(p);
        switch (e[0])
        {
            case "dir":
                if (e[1] != ".")
                {
                    Check(Posix.Mkdirat(-100, cp, Octal(e[2])), "mkdir");
                }
                Check(Posix.Fchmodat(-100, cp, Octal(e[2])), "chmod");
                break;
            case "file":
                File.WriteAllBytes(p, Encoding.UTF8.GetBytes(e[3]));
                Check(Posix.Fchmodat(-100, cp, Octal(e[2])), "chmod");
                break;
            case "big":
            {
                var b = new byte[int.Parse(e[3], CultureInfo.InvariantCulture)];
                for (int i = 0; i < b.Length; i++)
                {
                    b[i] = (byte)(i % 251);
                }
                File.WriteAllBytes(p, b);
                Check(Posix.Fchmodat(-100, cp, Octal(e[2])), "chmod");
                break;
            }
            case "xattr":
                Check(Posix.Lsetxattr(cp, CPath(e[2]), Encoding.UTF8.GetBytes(e[3]), 0), "setxattr");
                break;
            case "symlink":
                Check(Posix.Symlinkat(CPath(e[2]), -100, cp), "symlink");
                break;
            case "fifo":
                Check(Posix.Mknodat(-100, cp, 0x1000 | Octal(e[2]), 0), "mkfifo");
                Check(Posix.Fchmodat(-100, cp, Octal(e[2])), "chmod");
                break;
            case "chr":
            {
                ulong maj = ulong.Parse(e[3], CultureInfo.InvariantCulture), min = ulong.Parse(e[4], CultureInfo.InvariantCulture);
                ulong dev = ((maj & 0xfffff000) << 32) | ((maj & 0xfff) << 8) | ((min & 0xffffff00) << 12) | (min & 0xff);
                Check(Posix.Mknodat(-100, cp, 0x2000 | Octal(e[2]), dev), "mknod");
                Check(Posix.Fchmodat(-100, cp, Octal(e[2])), "chmod");
                break;
            }
            default:
                throw new InvalidOperationException($"unknown tree entry {e[0]}");
        }
    }

    private static readonly Lock s_procSelfMu = new();

    private static void OpenProcSelfFD()
    {
        lock (s_procSelfMu)
        {
            if (GoferFs.ProcSelfFD() < 0)
            {
                GoferFs.OpenProcSelfFD("/proc/self/fd");
            }
        }
    }

    /// <summary>
    /// Builds the oracle's host tree, feeds every recorded request to the C#
    /// gofer server, and compares each normalized response byte for byte.
    /// </summary>
    [Fact]
    public void ServerMatchesGoServer()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "the gofer golden needs root on Linux");
        uint oldMask = Posix.Umask(0x12);
        string root = Directory.CreateTempSubdirectory("gf").FullName;
        try
        {
            OpenProcSelfFD();
            var z = new Normalizer();
            var server = new Server();
            var peers = new Dictionary<string, Socket>();
            var mismatches = new List<string>();
            string? pending = null;
            string? pendingReq = null;
            int exchanges = 0;
            foreach (var line in Golden.Lines("goferfs", "server.txt"))
            {
                var f = line.Split(' ');
                switch (f[0])
                {
                    case "mk":
                        BuildTree(root, [.. f[1..].Select(h => Encoding.UTF8.GetString(Convert.FromHexString(h)))]);
                        break;
                    case "conn":
                    {
                        Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var peer, out var serverSock));
                        var config = new GoferConfig
                        {
                            HostUDS = (HostUDS)long.Parse(f[4], CultureInfo.InvariantCulture),
                            HostFifo = (HostFifo)long.Parse(f[5], CultureInfo.InvariantCulture),
                            CharDevicePolicy = (CharacterDevicePolicy)long.Parse(f[6], CultureInfo.InvariantCulture),
                            InodeNumbers = (InodeNumbers)long.Parse(f[7], CultureInfo.InvariantCulture),
                            DonateMountPointFD = f[8] == "true",
                            RUID = Posix.Getuid(),
                            EUID = Posix.Geteuid(),
                            RGID = Posix.Getgid(),
                            EGID = Posix.Getegid(),
                            Groups = [0],
                            CanSetGroups = f[9] == "true",
                            RejectDirOrSymlinkRoot = f[10] == "true",
                        };
                        Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, root + f[2], GoferFs.ConnectionOpts(f[3] == "true"), GoferFs.NewConnectionImpl(config), out var conn));
                        server.StartConnection(conn!);
                        peers[f[1]] = peer!;
                        break;
                    }
                    case "req":
                    {
                        var req = Convert.FromHexString(f[2]);
                        Assert.Equal(Errno.NOERRNO, SockCommunicator.WriteTo(peers[f[1]], req, []));
                        var resp = ReadMsg(peers[f[1]], 4, out var fds);
                        Assert.NotNull(resp);
                        foreach (int fd in fds)
                        {
                            Posix.Close(fd);
                        }
                        z.Fix((MID)BinaryPrimitives.ReadUInt16LittleEndian(resp.AsSpan(4)), resp.AsSpan(8));
                        pending = $"resp {f[1]} {fds.Length} {Convert.ToHexStringLower(resp)}";
                        pendingReq = f[2];
                        break;
                    }
                    case "resp":
                        exchanges++;
                        if (pending != line)
                        {
                            mismatches.Add($"request {pendingReq}\n go {line}\n cs {pending}");
                        }
                        pending = null;
                        break;
                    case "close":
                        peers[f[1]].Shutdown();
                        break;
                }
            }
            foreach (var p in peers.Values)
            {
                p.Shutdown();
            }
            server.Wait();
            server.Destroy();
            foreach (var p in peers.Values)
            {
                p.Close();
            }
            Assert.True(exchanges > 150);
            Assert.Empty(mismatches);
        }
        finally
        {
            Posix.Umask(oldMask);
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>A communicator over a plain buffer, for calling handlers directly.</summary>
    private sealed class BufComm : FdTracker, ICommunicator
    {
        public readonly byte[] Buf = new byte[1 << 16];

        public Span<byte> PayloadBuf(uint size) => Buf.AsSpan(0, (int)size);

        public Errno SndRcvMessage(MID m, uint payloadLen, byte wantFDs, out MID respM, out uint respPayloadLen) =>
            throw new NotSupportedException();
    }

    /// <summary>A 4 KiB PRead, a PWrite, and an FStat of a host file do not allocate.</summary>
    [Fact]
    public void ReadWriteStatDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux only");
        OpenProcSelfFD();
        string root = Directory.CreateTempSubdirectory("gf").FullName;
        try
        {
            File.WriteAllBytes(Path.Combine(root, "file"), new byte[8192]);
            var server = new Server();
            Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var clientSock, out var serverSock));
            Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, root, GoferFs.ConnectionOpts(false), GoferFs.NewConnectionImpl(new GoferConfig()), out var conn));
            var comm = new BufComm();
            Assert.Equal(MID.Mount, conn!.HandleMsg(comm, MID.Mount, 0, out _, out _));
            new WalkReq { DirFD = 1, Path = new StringArray(["file"u8.ToArray()]) }.MarshalBytes(comm.Buf);
            Assert.Equal(MID.Walk, conn.HandleMsg(comm, MID.Walk, 8 + 2 + 2 + 4, out _, out _));
            new OpenAtReq { FD = 2, Flags = 2 }.MarshalUnsafe(comm.Buf);
            Assert.Equal(MID.OpenAt, conn.HandleMsg(comm, MID.OpenAt, OpenAtReq.EncodedSize, out _, out var donated));
            foreach (int fd in donated)
            {
                Posix.Close(fd);
            }
            ulong ofd = BinaryPrimitives.ReadUInt64LittleEndian(comm.Buf);
            var pread = new PReadReq { FD = ofd, Count = 4096, Offset = 0 };
            var pwrite = new PWriteReq { FD = ofd, Offset = 0, NumBytes = 4, Buf = "abcd"u8.ToArray() };
            var fstat = new StatReq { FD = 2 };
            MID m1 = 0, m2 = 0, m3 = 0;
            long allocated = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    pread.MarshalUnsafe(comm.Buf);
                    m1 = conn.HandleMsg(comm, MID.PRead, PReadReq.EncodedSize, out _, out _);
                    pwrite.MarshalBytes(comm.Buf);
                    m2 = conn.HandleMsg(comm, MID.PWrite, 24, out _, out _);
                    fstat.MarshalUnsafe(comm.Buf);
                    m3 = conn.HandleMsg(comm, MID.FStat, StatReq.EncodedSize, out _, out _);
                }
            });
            Assert.Equal(MID.PRead, m1);
            Assert.Equal(MID.PWrite, m2);
            Assert.Equal(MID.FStat, m3);
            Assert.Equal(0, allocated);
            clientSock!.Close();
            serverSock!.Close();
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private sealed class FakeExtension(string name, Dictionary<string, string>? overrides) : IExtension, IPrepareGofer, ISetFlags
    {
        public bool FlagsSet;

        public string Name() => name;

        public IConnectionImpl? TryHandleMount(Gvx.Specs.Spec spec, Gvx.Specs.Mount? mount, string mountPath, bool readOnly, out ConnectionOpts opts)
        {
            opts = default;
            return null;
        }

        public SyscallRules SeccompRules() => new();

        public GoferPrepareResult PrepareGofer(GoferPrepareContext ctx) => new() { FlagOverrides = overrides };

        public void SetFlags(FlagSet f) => FlagsSet = true;
    }

    /// <summary>Extensions register in order, add flags, and merge their flag overrides.</summary>
    [Fact]
    public void ExtensionsMergeOverrides()
    {
        Extension.Reset();
        try
        {
            Assert.Null(Extension.PrepareGofer(new GoferPrepareContext()).FlagOverrides);
            var a = new FakeExtension("a", new() { ["x"] = "1", ["y"] = "2" });
            var b = new FakeExtension("b", null);
            var c = new FakeExtension("c", new() { ["y"] = "3" });
            Extension.Register(a);
            Extension.Register(b);
            Extension.Register(c);
            Assert.Equal(["a", "b", "c"], Extension.Registered().Select(e => e.Name()));
            var r = Extension.PrepareGofer(new GoferPrepareContext());
            Assert.Equal("1", r.FlagOverrides!["x"]);
            Assert.Equal("3", r.FlagOverrides["y"]);
            Extension.SetFlags(new FlagSet("gofer", ErrorHandling.ContinueOnError));
            Assert.True(a.FlagsSet && b.FlagsSet && c.FlagsSet);
        }
        finally
        {
            Extension.Reset();
        }
    }

    /// <summary>Go: groupsAlreadySet compares sets and never trusts the overflow GID.</summary>
    [Fact]
    public void GroupsAlreadySet()
    {
        Assert.True(GoferFs.GroupsAlreadySet([3, 1, 1], [1, 3]));
        Assert.False(GoferFs.GroupsAlreadySet([1], [1, 2]));
        Assert.False(GoferFs.GroupsAlreadySet([65534], [65534]));
        Assert.True(GoferFs.GroupsAlreadySet([], []));
    }
}
