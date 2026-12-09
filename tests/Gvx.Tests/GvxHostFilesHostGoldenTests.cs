// Replays the hostgolden step gvxhostfiles (oracle/hostgolden/gvxhostfiles.go)
// on the machine that runs the tests: the host terminal over a
// pseudo-terminal (Unix), the legacy volume link, the allocated size of a
// volume file, and the ephemeral image files.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sdk;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Gvx.Tests;

public sealed partial class GvxHostFilesHostGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    [GeneratedRegex("[0-9a-f]{32}")]
    private static partial Regex TokenRegex();

    private static string Entries(string dir)
    {
        if (!Directory.Exists(dir))
        {
            return "error";
        }
        var names = new List<string>();
        foreach (string p in Directory.EnumerateFileSystemEntries(dir))
        {
            names.Add(TokenRegex().Replace(Path.GetFileName(p), "TOKEN"));
        }
        names.Sort(StringComparer.Ordinal);
        return string.Join(',', names);
    }

    // A pseudo-terminal pair through /dev/ptmx, as the Go emitter opens it.
    private static (int Master, FileStream? Slave, string Name) OpenPty()
    {
        bool darwin = OperatingSystem.IsMacOS();
        int noctty = darwin ? 0x20000 : 0x100;
        int m = Posix.Open("/dev/ptmx\0"u8, 2 | noctty, 0);
        if (m < 0)
        {
            return (-1, null, "");
        }
        string name;
        if (darwin)
        {
            if (Posix.Ioctl(m, 0x20007454, Span<byte>.Empty) < 0 || Posix.Ioctl(m, 0x20007452, Span<byte>.Empty) < 0)
            {
                Posix.Close(m);
                return (-1, null, "");
            }
            byte[] buf = new byte[128];
            if (Posix.Ioctl(m, 0x40807453, buf) < 0)
            {
                Posix.Close(m);
                return (-1, null, "");
            }
            name = Encoding.UTF8.GetString(buf, 0, Array.IndexOf(buf, (byte)0));
        }
        else
        {
            byte[] zero = new byte[4];
            byte[] n = new byte[4];
            if (Posix.Ioctl(m, 0x40045431, zero) < 0 || Posix.Ioctl(m, 0x80045430, n) < 0)
            {
                Posix.Close(m);
                return (-1, null, "");
            }
            name = $"/dev/pts/{BinaryPrimitives.ReadInt32LittleEndian(n)}";
        }
        int s = Posix.Open(Encoding.UTF8.GetBytes(name + "\0"), 2 | noctty, 0);
        if (s < 0)
        {
            Posix.Close(m);
            return (-1, null, "");
        }
        return (m, new FileStream(new SafeFileHandle(s, ownsHandle: true), FileAccess.ReadWrite, 1), name);
    }

    private static string TermState(FileStream f)
    {
        int fd = (int)f.SafeFileHandle.DangerousGetHandle();
        if (OperatingSystem.IsMacOS())
        {
            byte[] t = new byte[72];
            if (Posix.Ioctl(fd, 0x40487413, t) < 0)
            {
                return "error";
            }
            return $"iflag=0x{BitConverter.ToUInt64(t, 0):x} oflag=0x{BitConverter.ToUInt64(t, 8):x} cflag=0x{BitConverter.ToUInt64(t, 16):x} lflag=0x{BitConverter.ToUInt64(t, 24):x} vmin={t[32 + 16]} vtime={t[32 + 17]}";
        }
        byte[] l = new byte[36];
        if (Posix.Ioctl(fd, 0x5401, l) < 0)
        {
            return "error";
        }
        return $"iflag=0x{BitConverter.ToUInt32(l, 0):x} oflag=0x{BitConverter.ToUInt32(l, 4):x} cflag=0x{BitConverter.ToUInt32(l, 8):x} lflag=0x{BitConverter.ToUInt32(l, 12):x} vmin={l[17 + 6]} vtime={l[17 + 5]}";
    }

    private static void SetWinsize(FileStream f, ushort rows, ushort cols)
    {
        byte[] ws = new byte[8];
        BinaryPrimitives.WriteUInt16LittleEndian(ws, rows);
        BinaryPrimitives.WriteUInt16LittleEndian(ws.AsSpan(2), cols);
        ulong req = OperatingSystem.IsMacOS() ? 0x80087467UL : 0x5414UL;
        Assert.True(Posix.Ioctl((int)f.SafeFileHandle.DangerousGetHandle(), req, ws) >= 0);
    }

    private static long Nlink(SafeFileHandle h)
    {
        int fd = (int)h.DangerousGetHandle();
        Span<byte> st = stackalloc byte[256];
        if (OperatingSystem.IsMacOS())
        {
            Assert.True(DarwinFs.Fstat(fd, st) >= 0);
            return BinaryPrimitives.ReadUInt16LittleEndian(st[6..]);
        }
        Assert.True(Posix.Fstatat(fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */) >= 0);
        return RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? (long)BinaryPrimitives.ReadUInt64LittleEndian(st[16..])
            : BinaryPrimitives.ReadUInt32LittleEndian(st[20..]);
    }

    private static string ErrText(Exception? e) => e?.Message ?? "<nil>";

    // Go: helperLines of oracle/gvxhostfileshost.
    private static void HelperLines(List<string> got)
    {
        bool win = OperatingSystem.IsWindows();
        string cmd = @"C:\Windows\System32\cmd.exe";
        (string Name, string Path, List<string> Args)[] cases =
        [
            ("exit3", win ? cmd : "/bin/sh", win ? ["/c", "exit 3"] : ["-c", "exit 3"]),
            ("sleep", win ? cmd : "/bin/sleep", win ? ["/c", "ping -n 30 127.0.0.1 >NUL"] : ["30"]),
        ];
        foreach ((string name, string path, List<string> args) in cases)
        {
            HelperProcess hp;
            try
            {
                hp = HelperProcess.Spawn(CancellationToken.None, new HelperSpec { Name = name, Path = path, Args = args });
            }
            catch (GvxException e)
            {
                got.Add($"helper {name} spawn {e.Message}");
                continue;
            }
            Exception? closeErr = null;
            if (name == "exit3")
            {
                hp.Done().Wait();
            }
            else
            {
                closeErr = hp.Close();
            }
            got.Add($"helper {name} name={GoText.Quote(hp.Name())} pid={B(hp.PID() > 0)} wait={GoText.Quote(ErrText(hp.Wait()))} close={GoText.Quote(ErrText(closeErr))}");
            _ = hp.Close();
        }
        foreach ((string name, string path) in new[] { ("empty", ""), ("missing", win ? @"C:\nonexistent-gvx\helper.exe" : "/nonexistent-gvx/helper") })
        {
            bool err = false, invalid = false;
            try
            {
                HelperProcess.Spawn(CancellationToken.None, new HelperSpec { Name = name, Path = path }).Close();
            }
            catch (GvxException e)
            {
                err = true;
                invalid = GvxErrors.Is(e, GvxErrors.ErrInvalidConfig);
            }
            got.Add($"helper {name} err={B(err)} invalid={B(invalid)}");
        }
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void HostFilesMatchGo()
    {
        string[] want = HostGolden.Lines("gvxhostfiles");
        var got = new List<string>();
        string tmp = Directory.CreateTempSubdirectory("sdk4-gvxhostfiles-").FullName;
        try
        {
            string plain = Path.Combine(tmp, "notaterminal");
            using var pr = new FileStream(plain, FileMode.Create, FileAccess.ReadWrite);
            (int master, FileStream? slave, string name) = OperatingSystem.IsWindows() ? (-1, null, "") : OpenPty();
            got.Add($"tty pty={B(slave is not null)}");
            if (slave is not null)
            {
                using (slave)
                {
                    got.Add($"tty isterm slave={B(GvxSdk.IsHostTerminal(slave))} pipe={B(GvxSdk.IsHostTerminal(pr))} nil={B(GvxSdk.IsHostTerminal(null))}");
                    SetWinsize(slave, 33, 101);
                    (ushort rows, ushort cols, bool ok) = GvxSdk.HostTerminalSize(pr, slave);
                    got.Add($"tty size {rows} {cols} {B(ok)}");
                    string p = GvxSdk.HostTerminalPath(slave, pr);
                    got.Add($"tty path matches={B(p == name)} empty={B(p.Length == 0)}");
                    got.Add($"tty before {TermState(slave)}");
                    (Action restore, bool active) = GvxSdk.EnterHostRawMode(slave, slave);
                    got.Add($"tty raw active={B(active)}");
                    got.Add($"tty after {TermState(slave)}");
                    restore();
                    got.Add($"tty restored {TermState(slave)}");
                }
                Posix.Close(master);
            }
            else
            {
                got.Add($"tty isterm pipe={B(GvxSdk.IsHostTerminal(pr))} nil={B(GvxSdk.IsHostTerminal(null))}");
                (ushort rows, ushort cols, bool ok) = GvxSdk.HostTerminalSize(pr, pr);
                got.Add($"tty size {rows} {cols} {B(ok)}");
            }
            (_, bool rawPipe) = GvxSdk.EnterHostRawMode(pr, pr);
            got.Add($"tty rawpipe active={B(rawPipe)}");

            string linkBase = Path.Combine(tmp, "link");
            string root = Path.Combine(linkBase, "volumes");
            string legacy = Path.Combine(linkBase, "legacy");
            Directory.CreateDirectory(root);
            File.WriteAllText(Path.Combine(root, "marker"), "gvx");
            bool lerr = false;
            try
            {
                GvxSdk.CreateLegacyVolumeLink(legacy, root);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                lerr = true;
            }
            bool resolves;
            try
            {
                resolves = File.ReadAllText(Path.Combine(legacy, "marker")) == "gvx";
            }
            catch (IOException)
            {
                resolves = false;
            }
            got.Add($"link err={B(lerr)} resolves={B(resolves)} entries={Entries(linkBase)}");

            long Alloc(int n)
            {
                string p = Path.Combine(tmp, $"alloc{n}");
                byte[] data = new byte[n];
                for (int i = 0; i < n; i++)
                {
                    data[i] = (byte)(i * 7 + 1);
                }
                using (var f = new FileStream(p, FileMode.Create, FileAccess.Write))
                {
                    f.Write(data);
                    f.Flush(flushToDisk: true);
                }
                Assert.Equal(Errno.NOERRNO, VolumeFileStat.Try(p, true, out VolumeFileStat st));
                return GvxSdk.FileAllocatedBytes(p, st);
            }
            got.Add($"alloc empty={Alloc(0)} mib={Alloc(1 << 20)}");

            if (OperatingSystem.IsWindows())
            {
                got.Add("eph staging none");
            }
            else
            {
                string dir = Path.Combine(tmp, "eph");
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "ephemeral-" + string.Concat(Enumerable.Repeat("ab", 16)) + ".ext4.staging"), "old");
                File.WriteAllText(Path.Combine(dir, "keep.txt"), "keep");
                using SafeFileHandle h = GvxSdk.OpenEphemeralStagingFile(dir);
                RandomAccess.Write(h, new byte[4096], 0);
                got.Add($"eph staging err=false entries={Entries(dir)} size={RandomAccess.GetLength(h)} nlink={Nlink(h)}");
            }
            string dir2 = Path.Combine(tmp, "eph2");
            using (SafeFileHandle g = GvxSdk.OpenEphemeralVolumeFile(dir2))
            {
                string open = Entries(dir2);
                RandomAccess.Write(g, new byte[8192], 0);
                long size = RandomAccess.GetLength(g);
                g.Dispose();
                got.Add($"eph volume err=false open={open} size={size} closed={Entries(dir2)}");
            }
            HelperLines(got);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
        Assert.Equal(want, got);
    }
}
