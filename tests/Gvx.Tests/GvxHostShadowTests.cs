// Replays tests/golden/gvxhost (oracle/golden_gvxhost.go): the Windows and
// macOS paths of openPlatform, probeExecutionBackends, and
// installHostLockdownBridges over scripted backends, tty_darwin.go and
// tty_windows.go over scripted terminals, the junction reparse buffer of
// volume_dir_link_windows.go, and the darwin and windows constants and
// layouts that the port hard-codes.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Sdk;
using Xunit;

namespace Gvx.Tests;

public sealed class GvxHostShadowTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static string Q(string s) => GoText.Quote(s);

    // The %q value that follows key= in a golden line.
    private static string QuotedAfter(string line, string key)
    {
        int i = line.IndexOf(" " + key + "=\"", StringComparison.Ordinal) + key.Length + 2;
        int j = i + 1;
        while (line[j] != '"')
        {
            j += line[j] == '\\' ? 2 : 1;
        }
        return GoTokens.Unquote(line[i..(j + 1)]);
    }

    // The bare value that follows key= in a golden line.
    private static string WordAfter(string line, string key)
    {
        int i = line.IndexOf(" " + key + "=", StringComparison.Ordinal) + key.Length + 2;
        int j = line.IndexOf(' ', i);
        return j < 0 ? line[i..] : line[i..j];
    }

    private static ulong Hex(string s) => ulong.Parse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static void AssertLines(string[] want, List<string> got)
    {
        Assert.Equal(want.Length, got.Count);
        for (int i = 0; i < want.Length; i++)
        {
            Assert.Equal(want[i], got[i]);
        }
    }

    private sealed record FakePlat(string Name);

    private sealed class FakeBackends : IBackendHost
    {
        public readonly List<string> Calls = [];
        public string Hw = "ok", Stub = "ok", Kvm = "ok";
        public bool KvmAvail;

        private static Exception Fail(string what, string outcome) =>
            new(outcome == "hinted" ? what + " down hinted" : what + " down");

        public Exception? NewWHPX(bool threadInit, out object? plat)
        {
            Calls.Add($"whpx(threadinit={B(threadInit)})");
            plat = Hw == "ok" ? new FakePlat("whpx") : null;
            return Hw == "ok" ? null : Fail("whpx", Hw);
        }

        public Exception? NewHVF(out object? plat)
        {
            Calls.Add("hvf");
            plat = Hw == "ok" ? new FakePlat("hvf") : null;
            return Hw == "ok" ? null : Fail("hvf", Hw);
        }

        public void Close(object plat) => Calls.Add("close " + ((FakePlat)plat).Name);

        public Exception? OpenSystrap(out object? plat, out string name)
        {
            Calls.Add("systrap");
            plat = Stub == "ok" ? new FakePlat("systrap") : null;
            name = Stub == "ok" ? "systrap" : "";
            return Stub == "ok" ? null : Fail("systrap", Stub);
        }

        public Exception? OpenKVM(bool lockdown, out object? plat, out string name)
        {
            Calls.Add($"kvm(lockdown={B(lockdown)})");
            plat = Kvm == "ok" ? new FakePlat("kvm") : null;
            name = Kvm == "ok" ? "kvm" : "";
            return Kvm == "ok" ? null : Fail("kvm", Kvm);
        }

        public Exception? ProbeStub()
        {
            Calls.Add("probestub");
            return Stub == "ok" ? null : Fail("stub", Stub);
        }

        public (bool Available, string Detail) ProbeKVM()
        {
            Calls.Add("probekvm");
            return KvmAvail ? (true, "available") : (false, "open /dev/kvm: no such file or directory");
        }

        public string Hint(string goos, Exception err) => err.Message.Contains("hinted", StringComparison.Ordinal) ? "fix " + goos : "";
    }

    private sealed class FakeBridges(bool on) : IBridgeHost
    {
        public readonly List<string> Calls = [];

        public object? ActiveWindowsFileBroker()
        {
            Calls.Add("activebroker");
            return on ? new object() : null;
        }

        public void InstallWindowsFileBroker(object broker) => Calls.Add("installbroker");

        public void RegisterThreadBinder() => Calls.Add("registerbinder(true)");
    }

    [Fact]
    public void PlatformSelectionMatchesGo()
    {
        var got = new List<string>();
        string[] outcomes = ["ok", "down", "hinted"];
        foreach (string g in new[] { "linux", "windows", "darwin", "android", "freebsd" })
        {
            foreach (string req in new[] { "auto", "whpx", "hvf", "systrap", "kvm", "bogus" })
            {
                foreach (string oc in outcomes)
                {
                    foreach (bool lockdown in new[] { false, true })
                    {
                        foreach (bool allow in new[] { false, true })
                        {
                            var h = new FakeBackends { Hw = oc, Stub = oc, Kvm = oc };
                            string name = "", fb = "", err = "";
                            bool unavail = false, invalid = false;
                            try
                            {
                                OpenedPlatform op = Sandbox.OpenPlatform(g, req, lockdown, allow, h);
                                name = op.Name;
                                fb = op.FallbackFrom?.Message ?? "";
                            }
                            catch (Exception e)
                            {
                                err = e.Message;
                                unavail = GvxErrors.Is(e, GvxErrors.ErrPlatformUnavailable);
                                invalid = GvxErrors.Is(e, GvxErrors.ErrInvalidConfig);
                            }
                            got.Add($"open {g} {req} {oc} {B(lockdown)} {B(allow)} calls={string.Join(',', h.Calls)} name={Q(name)} fb={Q(fb)} err={Q(err)} unavail={B(unavail)} invalid={B(invalid)}");
                        }
                    }
                }
            }
        }
        foreach (string g in new[] { "windows", "darwin", "linux", "freebsd" })
        {
            foreach (string hw in outcomes)
            {
                foreach (string stub in outcomes)
                {
                    foreach (bool kvm in new[] { false, true })
                    {
                        var h = new FakeBackends { Hw = hw, Stub = stub, KvmAvail = kvm };
                        var info = new SystemInfo { AvailableBackends = [] };
                        GvxSdk.ProbeExecutionBackends(info, g, h);
                        var det = new List<string>();
                        if (info.BackendDetails is not null)
                        {
                            foreach (string k in info.BackendDetails.Keys.Order(StringComparer.Ordinal))
                            {
                                det.Add($"{k}={Q(info.BackendDetails[k])}");
                            }
                        }
                        string warn = string.Join(',', (info.BackendWarnings ?? []).Select(Q));
                        got.Add($"probe {g} {hw} {stub} {B(kvm)} calls={string.Join(',', h.Calls)} default={Q(info.DefaultBackend)} avail={string.Join(',', info.AvailableBackends)} warn={warn} details={string.Join(';', det)} nildetails={B(info.BackendDetails is null)}");
                    }
                }
            }
        }
        foreach (bool on in new[] { false, true })
        {
            var h = new FakeBridges(on);
            Sandbox.InstallHostLockdownBridges(h);
            got.Add($"bridge {B(on)} calls={string.Join(',', h.Calls)}");
        }
        AssertLines(Golden.Lines("gvxhost", "platform.txt"), got);
    }

    // The streams of a terminal scenario: FileStreams over the null device whose
    // descriptors key the fakes, a non-file stream, and nulls.
    private sealed class Streams : IDisposable
    {
        public readonly Dictionary<string, FileStream> Files = [];
        public readonly Dictionary<long, string> Labels = [];

        public FileStream Open(string label)
        {
            var f = new FileStream(OperatingSystem.IsWindows() ? "NUL" : "/dev/null", FileMode.Open, FileAccess.ReadWrite);
            Files[label] = f;
            Labels[HostTerminal.Handle(f)!.Value] = label;
            return f;
        }

        public object? Get(string label) => label switch
        {
            "reader" => new MemoryStream([(byte)'x']),
            "nilfile" or "none" => null,
            _ => Files[label],
        };

        public void Dispose()
        {
            foreach (FileStream f in Files.Values)
            {
                f.Dispose();
            }
        }
    }

    private sealed class FakeTerm
    {
        public string Label = "";
        public bool Tty, WsErr, PathErr, SetFail;
        public byte[] Termios = new byte[DarwinHostTerminal.TermiosSize];
        public ushort Rows, Cols;
        public string Path = "";
    }

    private sealed class FakeDarwin(Streams s) : IDarwinTermiosHost
    {
        public readonly Dictionary<long, FakeTerm> Terms = [];
        public readonly List<string> Calls = [];

        private FakeTerm Of(long fd) => Terms[fd];

        public int GetTermios(long fd, ulong req, Span<byte> termios)
        {
            FakeTerm t = Of(fd);
            Calls.Add($"getattr({t.Label},0x{req:x})");
            if (req != DarwinHostTerminal.TIOCGETA || !t.Tty)
            {
                return 25;
            }
            t.Termios.CopyTo(termios);
            return 0;
        }

        public int SetTermios(long fd, ulong req, ReadOnlySpan<byte> termios)
        {
            FakeTerm t = Of(fd);
            Calls.Add($"setattr({t.Label},0x{req:x})");
            if (req != DarwinHostTerminal.TIOCSETA || !t.Tty)
            {
                return 25;
            }
            if (t.SetFail)
            {
                return 5;
            }
            termios.CopyTo(t.Termios);
            return 0;
        }

        public int GetWinsize(long fd, ulong req, Span<byte> winsize)
        {
            FakeTerm t = Of(fd);
            Calls.Add($"getwinsz({t.Label},0x{req:x})");
            if (req != DarwinHostTerminal.TIOCGWINSZ || !t.Tty || t.WsErr)
            {
                return 25;
            }
            winsize.Clear();
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(winsize, t.Rows);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(winsize[2..], t.Cols);
            return 0;
        }

        public int Fcntl(long fd, int cmd, Span<byte> buf)
        {
            FakeTerm t = Of(fd);
            Calls.Add($"fcntl({t.Label},{cmd})");
            if (cmd != DarwinHostTerminal.F_GETPATH)
            {
                return 22;
            }
            if (t.PathErr)
            {
                return 9;
            }
            Encoding.UTF8.GetBytes(t.Path).CopyTo(buf);
            return 0;
        }

        public string State(FakeTerm t)
        {
            ReadOnlySpan<byte> b = t.Termios;
            return $"iflag=0x{BitConverter.ToUInt64(b):x} oflag=0x{BitConverter.ToUInt64(b[8..]):x} cflag=0x{BitConverter.ToUInt64(b[16..]):x} lflag=0x{BitConverter.ToUInt64(b[24..]):x} cc={Convert.ToHexStringLower(b.Slice(DarwinHostTerminal.CcOffset, 20))}";
        }

        public string Label(long fd) => s.Labels[fd];
    }

    // Runs the case lines of a terminal golden and returns every line the
    // Go emitter writes after the setup lines.
    private static List<string> RunTerminalCases(string[] lines, Streams s, HostTerminal term, List<string> calls, Func<string, string?> state, bool stateBoth)
    {
        var got = new List<string>();
        foreach (string line in lines.Where(l => l.StartsWith("case ", StringComparison.Ordinal)))
        {
            string[] w = line.Split(' ');
            string inL = w[2][3..], outL = w[3][4..];
            object? input = s.Get(inL), output = s.Get(outL);
            got.Add(line);
            calls.Clear();
            bool a = term.IsTerminal(s.Get(inL)), b = term.IsTerminal(s.Get(outL));
            got.Add($"isterm {B(a)} {B(b)} calls={string.Join(',', calls)}");
            calls.Clear();
            got.Add($"path {Q(term.Path(input, output))} calls={string.Join(',', calls)}");
            calls.Clear();
            (ushort rows, ushort cols, bool ok) = term.Size(input, output);
            got.Add($"size {rows} {cols} {B(ok)} calls={string.Join(',', calls)}");
            calls.Clear();
            (Action restore, bool active) = term.EnterRaw(input, output);
            got.Add($"raw {B(active)} calls={string.Join(',', calls)}");
            void States()
            {
                foreach (string l in stateBoth ? new[] { inL, outL } : new[] { inL })
                {
                    if (state(l) is { } st)
                    {
                        got.Add(st);
                    }
                }
            }
            States();
            calls.Clear();
            restore();
            got.Add($"restore calls={string.Join(',', calls)}");
            States();
            calls.Clear();
            Action stop = term.WatchWinch(input, output, (_, _) => { });
            stop();
            got.Add($"watch calls={string.Join(',', calls)}");
        }
        return got;
    }

    [Fact]
    public void DarwinTerminalMatchesGo()
    {
        string[] lines = Golden.Lines("gvxhost", "ttydarwin.txt");
        using var s = new Streams();
        var host = new FakeDarwin(s);
        foreach (string line in lines.Where(l => l.StartsWith("setup ", StringComparison.Ordinal)))
        {
            string label = line.Split(' ')[1];
            FileStream f = s.Open(label);
            var t = new FakeTerm
            {
                Label = label,
                Tty = WordAfter(line, "tty") == "true",
                WsErr = WordAfter(line, "wserr") == "true",
                PathErr = WordAfter(line, "patherr") == "true",
                SetFail = WordAfter(line, "setfail") == "true",
                Path = QuotedAfter(line, "path"),
            };
            Span<byte> b = t.Termios;
            BitConverter.TryWriteBytes(b, Hex(WordAfter(line, "iflag")));
            BitConverter.TryWriteBytes(b[8..], Hex(WordAfter(line, "oflag")));
            BitConverter.TryWriteBytes(b[16..], Hex(WordAfter(line, "cflag")));
            BitConverter.TryWriteBytes(b[24..], Hex(WordAfter(line, "lflag")));
            Convert.FromHexString(WordAfter(line, "cc")).CopyTo(b[DarwinHostTerminal.CcOffset..]);
            string[] ws = WordAfter(line, "ws").Split('x');
            t.Rows = ushort.Parse(ws[0], CultureInfo.InvariantCulture);
            t.Cols = ushort.Parse(ws[1], CultureInfo.InvariantCulture);
            host.Terms[HostTerminal.Handle(f)!.Value] = t;
            Assert.Equal(line, $"setup {label} tty={B(t.Tty)} {host.State(t)} ws={t.Rows}x{t.Cols} wserr={B(t.WsErr)} path={Q(t.Path)} patherr={B(t.PathErr)} setfail={B(t.SetFail)}");
        }
        var term = new DarwinHostTerminal(host);
        string? State(string label) =>
            s.Files.TryGetValue(label, out FileStream? f) ? $"state {label} {host.State(host.Terms[HostTerminal.Handle(f)!.Value])}" : null;
        List<string> got = RunTerminalCases(lines, s, term, host.Calls, State, stateBoth: false);
        AssertLines([.. lines.Where(l => !l.StartsWith("setup ", StringComparison.Ordinal))], got);
    }

    private sealed class FakeConsole
    {
        public string Label = "";
        public bool Console, InfoErr, SetFail;
        public uint Mode;
        public short L, T, R, Bt;
    }

    private sealed class FakeWindows : IConsoleHost
    {
        public readonly Dictionary<long, FakeConsole> Consoles = [];
        public readonly List<string> Calls = [];

        public int GetMode(long handle, out uint mode)
        {
            FakeConsole c = Consoles[handle];
            Calls.Add($"getmode({c.Label})");
            mode = c.Console ? c.Mode : 0;
            return c.Console ? 0 : 6;
        }

        public int SetMode(long handle, uint mode)
        {
            FakeConsole c = Consoles[handle];
            Calls.Add($"setmode({c.Label},0x{mode:x})");
            if (!c.Console)
            {
                return 6;
            }
            if (c.SetFail)
            {
                return 87;
            }
            c.Mode = mode;
            return 0;
        }

        public int GetWindow(long handle, out short left, out short top, out short right, out short bottom)
        {
            FakeConsole c = Consoles[handle];
            Calls.Add($"getinfo({c.Label})");
            (left, top, right, bottom) = (c.L, c.T, c.R, c.Bt);
            return !c.Console || c.InfoErr ? 6 : 0;
        }
    }

    [Fact]
    public void WindowsTerminalMatchesGo()
    {
        string[] lines = Golden.Lines("gvxhost", "ttywindows.txt");
        using var s = new Streams();
        var host = new FakeWindows();
        foreach (string line in lines.Where(l => l.StartsWith("setup ", StringComparison.Ordinal)))
        {
            string label = line.Split(' ')[1];
            FileStream f = s.Open(label);
            short[] r = [.. WordAfter(line, "rect").Split(',').Select(x => short.Parse(x, CultureInfo.InvariantCulture))];
            var c = new FakeConsole
            {
                Label = label,
                Console = WordAfter(line, "console") == "true",
                Mode = (uint)Hex(WordAfter(line, "mode")),
                InfoErr = WordAfter(line, "infoerr") == "true",
                SetFail = WordAfter(line, "setfail") == "true",
                L = r[0],
                T = r[1],
                R = r[2],
                Bt = r[3],
            };
            host.Consoles[HostTerminal.Handle(f)!.Value] = c;
        }
        var term = new WindowsHostTerminal(host);
        string? State(string label) =>
            s.Files.TryGetValue(label, out FileStream? f) ? $"state {label} mode=0x{host.Consoles[HostTerminal.Handle(f)!.Value].Mode:x}" : null;
        List<string> got = RunTerminalCases(lines, s, term, host.Calls, State, stateBoth: true);
        AssertLines([.. lines.Where(l => !l.StartsWith("setup ", StringComparison.Ordinal))], got);
    }

    [Fact]
    public void JunctionReparseDataMatchesGo()
    {
        foreach (string line in Golden.Lines("gvxhost", "junction.txt"))
        {
            int q = line.IndexOf(" err=\"", StringComparison.Ordinal);
            string target = GoTokens.Unquote(line["junction ".Length..q]);
            string wantErr = QuotedAfter(line, "err");
            string wantData = WordAfter(line, "data");
            string err = "", data = "";
            try
            {
                data = Convert.ToHexStringLower(GvxSdk.BuildMountPointReparseDataAbs(target));
            }
            catch (GvxException e)
            {
                err = e.Message;
            }
            Assert.Equal(wantErr, err);
            Assert.Equal(wantData, data);
        }
    }

    [Fact]
    public void HostConstantsMatchGo()
    {
        var c = new Dictionary<string, long>();
        var field = new Dictionary<string, (long Off, long Size)>();
        var size = new Dictionary<string, long>();
        foreach (string line in Golden.Lines("gvxhost", "hostabi.txt"))
        {
            string[] w = line.Split(' ');
            switch (w[0])
            {
                case "const":
                    c[$"{w[1]}/{w[2]}/{w[3]}"] = long.Parse(w[4], CultureInfo.InvariantCulture);
                    break;
                case "field":
                    field[$"{w[2]}/{w[3]}.{w[4]}"] = (long.Parse(w[5], CultureInfo.InvariantCulture), long.Parse(w[6], CultureInfo.InvariantCulture));
                    break;
                case "size":
                    size[$"{w[2]}/{w[3]}"] = long.Parse(w[4], CultureInfo.InvariantCulture);
                    break;
            }
        }
        UnixHostAbi d = UnixHostAbi.DarwinAbi;
        foreach (string arch in new[] { "amd64", "arm64" })
        {
            long D(string n) => c[$"darwin/{arch}/{n}"];
            Assert.Equal(DarwinHostTerminal.TermiosSize, size[$"{arch}/Termios"]);
            Assert.Equal(DarwinHostTerminal.CcOffset, field[$"{arch}/Termios.Cc"].Off);
            Assert.Equal((0L, 8L), field[$"{arch}/Termios.Iflag"]);
            Assert.Equal((8L, 8L), field[$"{arch}/Termios.Oflag"]);
            Assert.Equal((16L, 8L), field[$"{arch}/Termios.Cflag"]);
            Assert.Equal((24L, 8L), field[$"{arch}/Termios.Lflag"]);
            Assert.Equal((0L, 2L), field[$"{arch}/Winsize.Row"]);
            Assert.Equal((2L, 2L), field[$"{arch}/Winsize.Col"]);
            Assert.Equal((long)DarwinHostTerminal.TIOCGETA, D("TIOCGETA"));
            Assert.Equal((long)DarwinHostTerminal.TIOCSETA, D("TIOCSETA"));
            Assert.Equal((long)DarwinHostTerminal.TIOCGWINSZ, D("TIOCGWINSZ"));
            Assert.Equal(DarwinHostTerminal.F_GETPATH, D("F_GETPATH"));
            Assert.Equal(DarwinHostTerminal.PathMax, D("PathMax"));
            Assert.Equal((long)DarwinHostTerminal.IGNBRK, D("IGNBRK"));
            Assert.Equal((long)DarwinHostTerminal.BRKINT, D("BRKINT"));
            Assert.Equal((long)DarwinHostTerminal.PARMRK, D("PARMRK"));
            Assert.Equal((long)DarwinHostTerminal.ISTRIP, D("ISTRIP"));
            Assert.Equal((long)DarwinHostTerminal.INLCR, D("INLCR"));
            Assert.Equal((long)DarwinHostTerminal.IGNCR, D("IGNCR"));
            Assert.Equal((long)DarwinHostTerminal.ICRNL, D("ICRNL"));
            Assert.Equal((long)DarwinHostTerminal.IXON, D("IXON"));
            Assert.Equal((long)DarwinHostTerminal.OPOST, D("OPOST"));
            Assert.Equal((long)DarwinHostTerminal.ECHO, D("ECHO"));
            Assert.Equal((long)DarwinHostTerminal.ECHONL, D("ECHONL"));
            Assert.Equal((long)DarwinHostTerminal.ICANON, D("ICANON"));
            Assert.Equal((long)DarwinHostTerminal.ISIG, D("ISIG"));
            Assert.Equal((long)DarwinHostTerminal.IEXTEN, D("IEXTEN"));
            Assert.Equal((long)DarwinHostTerminal.CSIZE, D("CSIZE"));
            Assert.Equal((long)DarwinHostTerminal.PARENB, D("PARENB"));
            Assert.Equal((long)DarwinHostTerminal.CS8, D("CS8"));
            Assert.Equal(DarwinHostTerminal.VMIN, D("VMIN"));
            Assert.Equal(DarwinHostTerminal.VTIME, D("VTIME"));
            Assert.Equal(d.ORdonly, D("O_RDONLY"));
            Assert.Equal(d.ORdwr, D("O_RDWR"));
            Assert.Equal(d.OCreat, D("O_CREAT"));
            Assert.Equal(d.OExcl, D("O_EXCL"));
            Assert.Equal(d.ODirectory, D("O_DIRECTORY"));
            Assert.Equal(d.OCloexec, D("O_CLOEXEC"));
            Assert.Equal(d.ONofollow, D("O_NOFOLLOW"));
            Assert.Equal(d.AtFdcwd, D("AT_FDCWD"));
            Assert.Equal(d.AtSymlinkNofollow, D("AT_SYMLINK_NOFOLLOW"));
            Assert.Equal(2, D("LOCK_EX"));
            Assert.Equal(4, D("LOCK_NB"));
            Assert.Equal(8, D("LOCK_UN"));
            Assert.Equal(((long)d.ModeOffset, 2L), field[$"{arch}/darwinRawStat_t.Mode"]);
            Assert.True(d.Mode16);
            Assert.Equal(((long)d.UidOffset, 4L), field[$"{arch}/darwinRawStat_t.Uid"]);
            Assert.Equal(((long)d.SizeOffset, 8L), field[$"{arch}/darwinRawStat_t.Size"]);
            Assert.Equal(((long)d.BlocksOffset, 8L), field[$"{arch}/darwinRawStat_t.Blocks"]);
            Assert.Equal(((long)d.MtimOffset, 16L), field[$"{arch}/darwinRawStat_t.Mtim"]);
            Assert.True(size[$"{arch}/darwinRawStat_t"] <= UnixHostAbi.StatBufferSize);
        }
        long W(string n) => c[$"windows/amd64/{n}"];
        Assert.Equal(WindowsHostTerminal.ENABLE_ECHO_INPUT, W("ENABLE_ECHO_INPUT"));
        Assert.Equal(WindowsHostTerminal.ENABLE_LINE_INPUT, W("ENABLE_LINE_INPUT"));
        Assert.Equal(WindowsHostTerminal.ENABLE_PROCESSED_INPUT, W("ENABLE_PROCESSED_INPUT"));
        Assert.Equal(WindowsHostTerminal.ENABLE_VIRTUAL_TERMINAL_INPUT, W("ENABLE_VIRTUAL_TERMINAL_INPUT"));
        Assert.Equal(WindowsHostTerminal.ENABLE_PROCESSED_OUTPUT, W("ENABLE_PROCESSED_OUTPUT"));
        Assert.Equal(WindowsHostTerminal.ENABLE_VIRTUAL_TERMINAL_PROCESSING, W("ENABLE_VIRTUAL_TERMINAL_PROCESSING"));
        Assert.Equal(GvxSdk.IoReparseTagMountPoint, W("IO_REPARSE_TAG_MOUNT_POINT"));
        Assert.Equal(GvxSdk.MaximumReparseDataBufferSize, W("MAXIMUM_REPARSE_DATA_BUFFER_SIZE"));
        Assert.Equal(0x900A4, W("FSCTL_SET_REPARSE_POINT"));
        Assert.Equal(0x40000000, W("GENERIC_WRITE"));
        Assert.Equal(3, W("OPEN_EXISTING"));
        Assert.Equal(0x02000000, W("FILE_FLAG_BACKUP_SEMANTICS"));
        Assert.Equal(0x00200000, W("FILE_FLAG_OPEN_REPARSE_POINT"));
        Assert.Equal(7, W("FILE_SHARE_READ") | W("FILE_SHARE_WRITE") | W("FILE_SHARE_DELETE"));
    }

    [Fact]
    public void LinuxHostAbiMatchesThisHost()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        // The volume store reads the same fields through UnixHostAbi as
        // through the .NET file APIs.
        string dir = Directory.CreateTempSubdirectory("sdk4-hostabi-").FullName;
        try
        {
            string f = Path.Combine(dir, "f");
            File.WriteAllBytes(f, new byte[12345]);
            Assert.Equal(Errno.NOERRNO, VolumeFileStat.Try(f, true, out VolumeFileStat st));
            Assert.True(st.IsRegular);
            Assert.Equal(12345, st.Size);
            Assert.Equal(new DateTimeOffset(File.GetLastWriteTimeUtc(f)).ToUnixTimeSeconds(), st.MtimeSec);
            Assert.Equal(Errno.NOERRNO, VolumeFileStat.Try(dir, true, out VolumeFileStat dst));
            Assert.True(dst.IsDir);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
