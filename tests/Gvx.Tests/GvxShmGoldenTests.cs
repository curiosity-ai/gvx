// Replays tests/golden/gvxshm: oracle/gvxshmshadow/driver.go run over
// pkg/gvx/shm with the Linux (memfd), Darwin (temporary file), and Windows
// backing files. The Darwin and Windows files build on Linux in the oracle's
// shadow module, so the port's ShmHost.Darwin and ShmHost.Windows paths
// replay here too. On real Darwin and Windows hosts the same driver runs
// through oracle/hostgolden ("gvxshm") and replays with the host's backing.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Shm;
using ShmPkg = Gvx.Shm.Shm;

namespace Gvx.Tests;

public sealed class GvxShmGoldenTests
{
    [Fact]
    public void LinuxBacking()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "memfd backing needs Linux");
        Replay(Golden.Lines("gvxshm", "linux.txt"), ShmHost.Linux);
    }

    [Fact]
    public void DarwinBackingOnLinux()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the oracle ran import_darwin.go over Linux files");
        Replay(Golden.Lines("gvxshm", "darwin.txt"), ShmHost.Darwin);
    }

    [Fact]
    public void WindowsBacking()
    {
        Replay(Golden.Lines("gvxshm", "windows.txt"), ShmHost.Windows);
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void HostBacking()
    {
        string[] lines = HostGolden.Lines("gvxshm");
        Assert.SkipWhen(lines.Length == 0, "Linux hosts are covered by the oracle golden");
        Replay(lines, ShmPkg.CurrentHost);
    }

    [Fact]
    public void DefaultQuota()
    {
        Assert.Equal(4UL << 30, ShmPkg.DefaultQuotaBytes(0));
        Assert.Equal(HostArch.PageSize, ShmPkg.DefaultQuotaBytes(3));
        Assert.Equal(1UL << 30, ShmPkg.DefaultQuotaBytes(4UL << 30));
        Assert.Equal(4UL << 30, ShmPkg.DefaultQuotaBytes(64UL << 30));
    }

    [Fact]
    public void MapInternalDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "memfd backing needs Linux");
        int fd = Backings.Create(ShmHost.Linux, "sealed", 4 * 4096, out Action close);
        try
        {
            var imp = new Importer(new Options("", 0, 0), ShmHost.Linux);
            ImportedRegion r = imp.ImportFD(fd, 0, 4 * 4096, true);
            var fr = new FileRange(4096, 8192);
            r.MapInternal(fr, AccessType.ReadWrite, out _);
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++)
            {
                r.MapInternal(fr, AccessType.ReadWrite, out _);
                r.IncRef(fr, 0);
                r.DecRef(fr);
            }
            long after = GC.GetAllocatedBytesForCurrentThread();
            Assert.Equal(0, after - before);
            r.Release();
            Assert.Equal(0UL, imp.UsedBytes());
        }
        finally
        {
            close();
        }
    }

    private static class Backings
    {
        public const int BadFD = 999999;

        public static int Create(ShmHost host, string kind, long size, out Action close)
        {
            close = () => { };
            switch (kind)
            {
                case "neg":
                    return -1;
                case "badfd":
                    return BadFD;
            }
            switch (host)
            {
                case ShmHost.Linux:
                {
                    int fd = Posix.MemfdCreate("gvx-shm-test\0"u8, 0x1 | 0x2);
                    Assert.True(fd >= 0);
                    Assert.Equal(0, Posix.Ftruncate(fd, size));
                    if (kind == "sealed")
                    {
                        // F_ADD_SEALS, F_SEAL_SHRINK.
                        Assert.Equal(0, Posix.Fcntl(fd, 1033, 0x2));
                    }
                    close = () => Posix.Close(fd);
                    return fd;
                }
                case ShmHost.Darwin:
                {
                    string dir = Directory.CreateTempSubdirectory("netbe_gvxshm_").FullName;
                    string path = Path.Combine(dir, "gvx-shm");
                    using (var f = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite))
                    {
                        f.SetLength(size);
                    }
                    int fd = Posix.Open(Encoding.UTF8.GetBytes(path + "\0"), 0x2 /* O_RDWR */, 0);
                    Assert.True(fd >= 0);
                    close = () =>
                    {
                        Posix.Close(fd);
                        Directory.Delete(dir, true);
                    };
                    return fd;
                }
                default:
                    return -1;
            }
        }
    }

    private static string Err(Action a)
    {
        try
        {
            a();
            return "ok";
        }
        catch (ShmException e)
        {
            return $"err {(e.Kind == ShmError.Other ? "Other" : e.Kind.ToString())} {GoText.Quote(e.Message)}";
        }
    }

    private static string ErrnoText(Errno e, bool bus = false) =>
        e == Errno.NOERRNO ? "ok" : (bus ? "bus " : "errno ") + ((uint)e).ToString(CultureInfo.InvariantCulture);

    private static string Acc(AccessType a) =>
        $"{(a.Read ? 'r' : '-')}{(a.Write ? 'w' : '-')}{(a.Execute ? 'x' : '-')}";

    private static AccessType ParseAcc(string s) => new(s[0] == 'r', s[1] == 'w', s[2] == 'x');

    private static string B(bool b) => b ? "true" : "false";

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static string Field(string[] f, string name) =>
        f.First(x => x.StartsWith(name + "=", StringComparison.Ordinal))[(name.Length + 1)..];

    private static (ulong, ulong) Range(string s)
    {
        string[] p = s.TrimStart('[').TrimEnd(')').Split(',');
        return (U(p[0]), U(p[1]));
    }

    private static void Replay(string[] lines, ShmHost host)
    {
        Importer? imp = null;
        var regions = new Dictionary<string, ImportedRegion>();
        var closers = new List<Action>();
        ulong page = HostArch.PageSize;
        try
        {
            foreach (string line in lines)
            {
                string[] f = line.Split(' ');
                string got;
                switch (f[0])
                {
                    case "goos":
                        got = $"goos {f[1]} page {page}";
                        break;
                    case "new":
                    {
                        string platform = Field(f, "platform")[1..^1];
                        var opts = new Options(platform, U(Field(f, "align")), U(Field(f, "quota")));
                        imp = new Importer(opts, host);
                        got = $"new platform={GoText.Quote(platform)} align={opts.HostMappingAlign} quota={opts.QuotaBytes} -> align={imp.Alignment()} quota={imp.QuotaBytes()}";
                        break;
                    }
                    case "import":
                    case "whole":
                    {
                        string id = f[1];
                        string kind = Field(f, "kind");
                        long bsize = long.Parse(Field(f, "bsize"), CultureInfo.InvariantCulture);
                        bool writable = Field(f, "writable") == "true";
                        int fd = Backings.Create(host, kind, bsize, out Action close);
                        closers.Add(close);
                        ImportedRegion? reg = null;
                        string res;
                        var sb = new StringBuilder();
                        if (f[0] == "import")
                        {
                            ulong offset = U(Field(f, "offset")), size = U(Field(f, "size"));
                            res = Err(() => reg = imp!.ImportFD(fd, offset, size, writable));
                            sb.Append($"import {id} kind={kind} bsize={bsize} offset={offset} size={size} writable={B(writable)} -> {res}");
                        }
                        else
                        {
                            ulong guest = U(Field(f, "guest")), max = U(Field(f, "max"));
                            res = Err(() => reg = imp!.ImportWholeFD(fd, guest, max, writable));
                            sb.Append($"whole {id} kind={kind} bsize={bsize} guest={guest} max={max} writable={B(writable)} -> {res}");
                        }
                        if (reg is not null)
                        {
                            regions[id] = reg;
                            sb.Append($" region size={reg.Size()} host={reg.HostSize()} bytes={reg.Bytes().Length}");
                        }
                        sb.Append($" used={imp!.UsedBytes()}");
                        got = sb.ToString();
                        break;
                    }
                    case "releaseall":
                        imp!.ReleaseAll();
                        got = $"releaseall used={imp.UsedBytes()} has={B(imp.HasImported())}";
                        break;
                    case "defaultquota":
                        got = $"defaultquota {f[1]} -> {ShmPkg.DefaultQuotaBytes(U(f[1]))}";
                        break;
                    case "noregion":
                    case "end":
                        got = $"{f[0]} used={imp!.UsedBytes()} has={B(imp.HasImported())}";
                        break;
                    default:
                        got = RegionOp(f, regions[f[1]], imp!);
                        break;
                }
                Assert.Equal(line, got);
            }
        }
        finally
        {
            foreach (ImportedRegion r in regions.Values)
            {
                r.Release();
                // Drop leftover references so every view unmaps.
                for (int i = 0; i < 64; i++)
                {
                    r.RemoveMapping(null!, null!, default, 0, false);
                }
                r.DecRef(new FileRange(0, 1UL << 40));
            }
            foreach (Action c in closers)
            {
                c();
            }
        }
    }

    private static string RegionOp(string[] f, ImportedRegion reg, Importer imp)
    {
        string id = f[1];
        switch (f[0])
        {
            case "incref":
            {
                (ulong s, ulong e) = Range(f[2]);
                reg.IncRef(new FileRange(s, e), 0);
                return $"incref {id} [{s},{e})";
            }
            case "decref":
            {
                (ulong s, ulong e) = Range(f[2]);
                reg.DecRef(new FileRange(s, e));
                return $"decref {id} [{s},{e}) unmapped={B(reg.Unmapped())} used={imp.UsedBytes()}";
            }
            case "mapinternal":
            {
                (ulong s, ulong e) = Range(f[2]);
                AccessType at = ParseAcc(f[3]);
                Errno err = reg.MapInternal(new FileRange(s, e), at, out BlockSeq bs);
                var sb = new StringBuilder($"mapinternal {id} [{s},{e}) {Acc(at)} -> {ErrnoText(err)}");
                if (err == Errno.NOERRNO)
                {
                    sb.Append($" n={bs.NumBytes}");
                    if (at.Write)
                    {
                        byte v = byte.Parse(f.First(x => x.StartsWith("wrote=", StringComparison.Ordinal))[6..], CultureInfo.InvariantCulture);
                        bs.Head().ToSpan()[0] = v;
                        sb.Append($" wrote={v} read={reg.Bytes()[(int)s]}");
                    }
                }
                return sb.ToString();
            }
            case "datafd":
            {
                (ulong s, ulong e) = Range(f[2]);
                Errno err = reg.DataFD(new FileRange(s, e), out long fd);
                return $"datafd {id} [{s},{e}) -> {ErrnoText(err)} valid={B(fd >= 0)}";
            }
            case "fd":
                return $"fd {id} valid={B(reg.FD() >= 0)}";
            case "configure":
            {
                var opts = new MMapOpts { Perms = ParseAcc(Field(f, "perms")), MaxPerms = AccessType.AnyAccess, Private = Field(f, "private") == "true" };
                string head = $"configure {id} perms={Acc(opts.Perms)} private={B(opts.Private)}";
                Errno err = reg.ConfigureMMap(opts);
                return $"{head} -> {ErrnoText(err)} max={Acc(opts.MaxPerms)}";
            }
            case "addmapping":
            case "copymapping":
            {
                ulong len = U(Field(f, "len")), off = U(Field(f, "off"));
                bool writable = Field(f, "writable") == "true";
                var ar = new AddrRange(0x10000, 0x10000 + len);
                Errno err = f[0] == "addmapping"
                    ? reg.AddMapping(null!, null!, ar, off, writable)
                    : reg.CopyMapping(null!, null!, ar, ar, off, writable);
                return $"{f[0]} {id} len={len} off={off} writable={B(writable)} -> {ErrnoText(err)}";
            }
            case "removemapping":
                reg.RemoveMapping(null!, null!, default, 0, false);
                return $"removemapping {id} unmapped={B(reg.Unmapped())} used={imp.UsedBytes()}";
            case "translate":
            {
                (ulong rs, ulong re) = Range(Field(f, "req"));
                (ulong os, ulong oe) = Range(Field(f, "opt"));
                AccessType at = ParseAcc(f[4]);
                Errno err = reg.Translate(null!, new MappableRange(rs, re), new MappableRange(os, oe), at, out Translation[] ts, out bool bus);
                var sb = new StringBuilder($"translate {id} req=[{rs},{re}) opt=[{os},{oe}) {Acc(at)} -> {ErrnoText(err, bus)}");
                foreach (Translation t in ts)
                {
                    sb.Append($" [{t.Source.Start},{t.Source.End})@{t.Offset} {Acc(t.Perms)} self={B(ReferenceEquals(t.File, reg))}");
                }
                return sb.ToString();
            }
            case "release":
                reg.Release();
                return $"release {id} unmapped={B(reg.Unmapped())} used={imp.UsedBytes()}";
            case "info":
                return $"info {id} size={reg.Size()} host={reg.HostSize()} writable={B(reg.Writable())} unmapped={B(reg.Unmapped())} bytes={reg.Bytes().Length} huge={B(reg.MayUseHugepages())} inval={ErrnoText(reg.InvalidateUnsavable(null!))}";
            default:
                throw new InvalidOperationException("unknown op " + f[0]);
        }
    }
}
