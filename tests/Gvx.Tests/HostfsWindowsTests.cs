// Replays tests/golden/hostfsshadow/windows.txt, which
// oracle/hostfsshadow/emit_win.go writes over the Windows functions of
// pkg/sentry/fsimpl/hostfs that oracle/golden_hostfswin.go extracts: name
// rules, FILETIME conversion, reparse and directory buffers, error tables,
// and pathAtOrBelow. The random inputs come from the golden lines.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Tests;

public class HostfsWindowsTests
{
    private static string Q(string latin1) => GoText.Quote(Encoding.Latin1.GetBytes(latin1));

    private static string ErrText(Errno e) =>
        e == Errno.NOERRNO ? "ok" : "e" + ((uint)HostfsErrors.TranslateError(e)).ToString(CultureInfo.InvariantCulture);

    // Unquotes a Go %q string to a workspace string (one char per byte).
    private static string Unquote(string q)
    {
        Assert.True(q.Length >= 2 && q[0] == '"' && q[^1] == '"', q);
        var b = new List<byte>();
        for (int i = 1; i < q.Length - 1; i++)
        {
            char c = q[i];
            if (c != '\\')
            {
                b.AddRange(Encoding.UTF8.GetBytes(q.Substring(i, char.IsHighSurrogate(c) ? 2 : 1)));
                i += char.IsHighSurrogate(c) ? 1 : 0;
                continue;
            }
            char e = q[++i];
            switch (e)
            {
                case 'x':
                    b.Add(Convert.ToByte(q.Substring(i + 1, 2), 16));
                    i += 2;
                    break;
                case 'u':
                case 'U':
                {
                    int n = e == 'u' ? 4 : 8;
                    b.AddRange(Encoding.UTF8.GetBytes(char.ConvertFromUtf32(Convert.ToInt32(q.Substring(i + 1, n), 16))));
                    i += n;
                    break;
                }
                default:
                    b.Add(e switch
                    {
                        'a' => 7,
                        'b' => 8,
                        'f' => 12,
                        'n' => 10,
                        'r' => 13,
                        't' => 9,
                        'v' => 11,
                        _ => (byte)e,
                    });
                    break;
            }
        }
        return Encoding.Latin1.GetString([.. b]);
    }

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string Replay(string line)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "name":
            {
                string q = f[1] == "rand" ? line["name rand ".Length..line.LastIndexOf(' ')] : line["name ".Length..line.LastIndexOf(' ')];
                string n = Unquote(q);
                string r = ErrText(WinLogic.ValidateWindowsName(n));
                return f[1] == "rand" ? $"name rand {q} {r}" : $"name {q} {r}";
            }
            case "ft2t":
            {
                (long sec, long nsec) = WinLogic.FiletimeToTime(ulong.Parse(f[1], CultureInfo.InvariantCulture));
                return string.Create(CultureInfo.InvariantCulture, $"ft2t {f[1]} {sec} {nsec}");
            }
            case "t2ft":
            {
                bool ok = WinLogic.TimeToFiletime(L(f[1]), L(f[2]), out uint lo, out uint hi);
                return string.Create(CultureInfo.InvariantCulture, $"t2ft {f[1]} {f[2]} {lo} {hi} {(ok ? "ok" : "e22")}");
            }
            case "reparse":
            {
                byte[] buf = Convert.FromHexString(f[2]);
                bool ok = WinLogic.ParseSymlinkReparse(buf, out string t, out int werr);
                return $"reparse {f[1]} {f[2]} {Q(t)} {(ok ? "ok" : "win" + werr.ToString(CultureInfo.InvariantCulture))}";
            }
            case "dir":
            {
                var output = new List<HostDirEntry>();
                Errno err = WinLogic.ParseDirBuffer(Convert.FromHexString(f[2]), output);
                var sb = new StringBuilder($"dir {f[1]} {f[2]} {ErrText(err)}");
                foreach (HostDirEntry e in output)
                {
                    sb.Append(CultureInfo.InvariantCulture, $" {Q(e.Name)}:{(int)e.Kind}:{e.Ino}");
                }
                return sb.ToString();
            }
            case "kind":
            {
                uint a = Convert.ToUInt32(f[1][2..], 16), ea = Convert.ToUInt32(f[2][2..], 16);
                return $"kind {f[1]} {f[2]} {(int)WinLogic.DirEntryKind(a, ea)}";
            }
            case "nt":
            {
                bool ok = WinLogic.NtStatusErrno(Convert.ToUInt32(f[1][2..], 16), out Errno e);
                return $"nt {f[1]} {(ok ? "true" : "false")} {(ok ? ErrText(e) : "ok")}";
            }
            case "below":
            {
                int mid = line.IndexOf("\" \"", StringComparison.Ordinal) + 1;
                string a = line["below ".Length..mid], b = line[(mid + 1)..line.LastIndexOf(' ')];
                return $"below {a} {b} {(WinLogic.PathAtOrBelow(Unquote(a), Unquote(b)) ? "true" : "false")}";
            }
        }
        return line;
    }

    [Fact]
    public void WindowsLogicMatchesGo()
    {
        string[] want = Golden.Lines("hostfsshadow", "windows.txt");
        var mismatches = new List<string>();
        var wantWin32 = new List<string>();
        foreach (string line in want)
        {
            if (line.StartsWith("win32 ", StringComparison.Ordinal))
            {
                wantWin32.Add(line);
                continue;
            }
            if (line.StartsWith("dirbad ", StringComparison.Ordinal))
            {
                continue;
            }
            string got = Replay(line);
            if (got != line)
            {
                mismatches.Add($"want: {line}\n  got:  {got}");
            }
        }
        var gotWin32 = new List<string>();
        for (int i = 0; i < 5000; i++)
        {
            if (WinLogic.Win32Errno(i, out Errno e))
            {
                gotWin32.Add($"win32 {i} {ErrText(e)}");
            }
        }
        Assert.Equal(wantWin32, gotWin32);
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(20)) + $"\n({mismatches.Count} mismatches)");
    }

    [Fact]
    public void MalformedDirBuffersFail()
    {
        string[] want = Golden.Lines("hostfsshadow", "windows.txt");
        Assert.Contains("dirbad short e5", want);
        Assert.Contains("dirbad odd e5", want);
        byte[] rec = new byte[112];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(60), 6);
        "a\0b\0c\0"u8.CopyTo(rec.AsSpan(104));
        Assert.Equal(Errno.EIO, WinLogic.ParseDirBuffer(rec.AsSpan(0, 100), []));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(60), 3);
        Assert.Equal(Errno.EIO, WinLogic.ParseDirBuffer(rec, []));
    }
}
