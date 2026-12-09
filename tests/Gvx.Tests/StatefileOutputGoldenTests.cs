// Replays tests/golden/statefileout, produced by oracle/golden_statefileout.go:
// writeOutputFile of runsc/cmd/sentry/forwardcmd/statefile.go writes the
// "runsc statefile --output" result through regular files, symbolic links,
// directories, sticky directories, and /dev/null. The test repeats each
// case's setup operations from the golden and lists what the case leaves.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Cmd.Sentry.Forwardcmd;

namespace Gvx.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("linux")]
public sealed class StatefileOutputGoldenTests
{
    private static byte[] Z(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static bool X64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    // Mode and uid of a path, without following a final symbolic link.
    private static (uint Mode, uint Uid) Lstat(string p)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(-100, Z(p), st, 0x100 /* AT_SYMLINK_NOFOLLOW */);
        Assert.Equal(0, r);
        return (BinaryPrimitives.ReadUInt32LittleEndian(st[(X64 ? 24 : 16)..]), BinaryPrimitives.ReadUInt32LittleEndian(st[(X64 ? 28 : 24)..]));
    }

    private static void Chmod(string p, string octal)
    {
        uint m = Convert.ToUInt32(octal, 8);
        File.SetUnixFileMode(p, (UnixFileMode)(m & 0xFFF));
    }

    // Every entry under dir, without descending through symbolic links (Go: filepath.Walk).
    private static List<string> Walk(string dir)
    {
        var o = new List<string>();
        foreach (string p in Directory.EnumerateFileSystemEntries(dir))
        {
            o.Add(p);
            if ((Lstat(p).Mode & 0xF000) == 0x4000)
            {
                o.AddRange(Walk(p));
            }
        }
        return o;
    }

    private static string Umask()
    {
        foreach (string l in File.ReadAllLines("/proc/self/status"))
        {
            if (l.StartsWith("Umask:", StringComparison.Ordinal))
            {
                return l[6..].Trim();
            }
        }
        return "";
    }

    /// <summary>Every case's result and the files it leaves match Go.</summary>
    [Fact]
    public void MatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "the golden runs as root on Linux");
        Assert.SkipUnless(Umask() == "0022", "the golden runs with umask 022");
        string[] lines = Golden.Lines("statefileout", "statefileout.txt");
        string root = Directory.CreateTempSubdirectory("gvx-sfo-").FullName;
        try
        {
            File.SetUnixFileMode(root, (UnixFileMode)0x1ED /* 0755 */);
            var got = new StringBuilder();
            int n = 0;
            string d = "";
            string Abs(string p)
            {
                p = p.Replace("$D", d, StringComparison.Ordinal);
                return p.StartsWith('/') ? p : d + "/" + p;
            }
            foreach (string line in lines)
            {
                string[] f = line.Split(' ', 4);
                switch (f[0])
                {
                    case "case":
                        d = Path.Combine(root, (n++).ToString(System.Globalization.CultureInfo.InvariantCulture));
                        Directory.CreateDirectory(d);
                        File.SetUnixFileMode(d, (UnixFileMode)0x1ED);
                        File.WriteAllText(d + "/in", "input\n");
                        Chmod(d + "/in", "0644");
                        got.Append(line).Append('\n');
                        break;
                    case "file":
                        File.WriteAllText(Abs(f[1]), f[3]);
                        Chmod(Abs(f[1]), f[2]);
                        got.Append(line).Append('\n');
                        break;
                    case "dir":
                        Directory.CreateDirectory(Abs(f[1]));
                        Chmod(Abs(f[1]), f[2]);
                        got.Append(line).Append('\n');
                        break;
                    case "link":
                        File.CreateSymbolicLink(Abs(f[2]), f[1].Replace("$D", d, StringComparison.Ordinal));
                        got.Append(line).Append('\n');
                        break;
                    case "chown":
                        Assert.Equal(0, Posix.Fchownat(-100, Z(Abs(f[1])), int.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture), 0, 0x100));
                        got.Append(line).Append('\n');
                        break;
                    case "write":
                    {
                        got.Append(line).Append('\n');
                        Assert.Equal(Errno.NOERRNO, StatefileOutput.Stat(d + "/in", out StatefileStat inStat));
                        bool fail = f[2] == "fail";
                        string? err = StatefileOutput.Write(Abs(f[1]), inStat, s =>
                        {
                            if (fail)
                            {
                                s.Write("partial"u8);
                                return "boom";
                            }
                            s.Write("new-data\n"u8);
                            return null;
                        });
                        got.Append(err is null ? "ok\n" : $"err {err.Replace(d, "$D", StringComparison.Ordinal)}\n");
                        break;
                    }
                    case "end":
                    {
                        var ls = new List<string>();
                        foreach (string p in Walk(d))
                        {
                            (uint mode, uint uid) = Lstat(p);
                            string rel = p[(d.Length + 1)..];
                            string typ, data;
                            uint perm = mode & 0xFFF;
                            switch (mode & 0xF000)
                            {
                                case 0x8000:
                                    typ = "file";
                                    data = GoText.Quote(File.ReadAllBytes(p));
                                    break;
                                case 0x4000:
                                    typ = "dir";
                                    data = "-";
                                    break;
                                default:
                                    typ = "link";
                                    data = GoText.Quote(new FileInfo(p).LinkTarget!.Replace(d, "$D", StringComparison.Ordinal));
                                    perm = 0x1FF;
                                    break;
                            }
                            ls.Add($"ls {rel} {typ} {Convert.ToString(perm, 8).PadLeft(4, '0')} {uid} {data}");
                        }
                        ls.Sort(StringComparer.Ordinal);
                        foreach (string l in ls)
                        {
                            got.Append(l).Append('\n');
                        }
                        got.Append("end\n");
                        break;
                    }
                    default:
                        // Result and listing lines come from the replay.
                        break;
                }
            }
            Assert.Equal(string.Join('\n', lines) + "\n", got.ToString());
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
