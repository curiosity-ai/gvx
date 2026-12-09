// Replays tests/golden/ext4litewin/windows.txt (oracle/ext4litewinshadow):
// the Go functions of storage_windows.go ran on Linux against a scripted
// fake of the Win32 and ntdll calls. The C# port runs each script against
// the same fake and must make the same calls and return the same results.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Sentry.Fsimpl.Ext4lite;

namespace Gvx.Tests;

public sealed class Ext4liteWindowsStorageTests
{
    private sealed class FakeHost : IWindowsStorageHost
    {
        public Queue<(uint Attrs, long Size, int Err)> Info = new();
        public (uint Attrs, long Size, int Err) LastInfo;
        public Queue<(uint Status, long Caller, uint Spu, uint Bps)> Vol = new();
        public (uint Status, long Caller, uint Spu, uint Bps) LastVol;
        public Queue<int> Set = new();
        public Queue<int> Ioctl = new();
        public Queue<int> Lock = new();
        public Queue<int> Unlock = new();
        public Queue<int> Create = new();
        public Queue<int> CloseQ = new();
        public Queue<int> Write = new();
        public List<string> Trace = [];

        private static int Pop(Queue<int> q) => q.Count == 0 ? 0 : q.Dequeue();

        public int GetFileInformation(nint h, out uint attrs, out long size)
        {
            Trace.Add("info");
            if (Info.Count > 0)
            {
                LastInfo = Info.Dequeue();
            }
            attrs = 0;
            size = 0;
            if (LastInfo.Err != 0)
            {
                return LastInfo.Err;
            }
            attrs = LastInfo.Attrs;
            size = LastInfo.Size;
            return 0;
        }

        public int SetFileInformation(nint h, int cls, scoped ReadOnlySpan<byte> info)
        {
            long v = info.Length switch
            {
                1 => info[0],
                8 => BinaryPrimitives.ReadInt64LittleEndian(info),
                _ => 0,
            };
            Trace.Add($"set {cls} {info.Length} {v}");
            return Pop(Set);
        }

        public int DeviceIoControl(nint h, uint code, scoped ReadOnlySpan<byte> input)
        {
            Trace.Add(input.IsEmpty
                ? $"ioctl 0x{code:x} 0"
                : $"ioctl 0x{code:x} {input.Length} {BinaryPrimitives.ReadInt64LittleEndian(input)} {BinaryPrimitives.ReadInt64LittleEndian(input[8..])}");
            return Pop(Ioctl);
        }

        public int LockFileEx(nint h, uint flags, uint lenLow, uint lenHigh)
        {
            Trace.Add($"lock {flags} 0x{lenLow:x} 0x{lenHigh:x}");
            return Pop(Lock);
        }

        public int UnlockFileEx(nint h, uint lenLow, uint lenHigh)
        {
            Trace.Add($"unlock 0x{lenLow:x} 0x{lenHigh:x}");
            return Pop(Unlock);
        }

        public int CreateFile(string path, uint access, uint share, uint disposition, uint attrs, out nint h)
        {
            Trace.Add($"create 0x{access:x} {share} {disposition} 0x{attrs:x}");
            int err = Pop(Create);
            h = err == 0 ? 7 : 0;
            return err;
        }

        public int CloseHandle(nint h)
        {
            Trace.Add("close");
            return Pop(CloseQ);
        }

        public uint QueryVolumeInformation(nint h, scoped Span<byte> info, int cls)
        {
            Trace.Add($"ntqueryvolume {info.Length} {cls}");
            if (Vol.Count > 0)
            {
                LastVol = Vol.Dequeue();
            }
            if (LastVol.Status == 0)
            {
                BinaryPrimitives.WriteInt64LittleEndian(info[8..], LastVol.Caller);
                BinaryPrimitives.WriteUInt32LittleEndian(info[24..], LastVol.Spu);
                BinaryPrimitives.WriteUInt32LittleEndian(info[28..], LastVol.Bps);
            }
            return LastVol.Status;
        }

        public int WriteAt(nint h, scoped ReadOnlySpan<byte> p, long off)
        {
            Trace.Add($"write {off} {p.Length}");
            Assert.True(!p.ContainsAnyExcept((byte)0), "nonzero write");
            return Pop(Write);
        }

        public void SleepMillisecond()
        {
        }
    }

    private static Queue<int> Ints(string v) =>
        new(v == "-" ? [] : v.Split(',').Select(x => int.Parse(x, CultureInfo.InvariantCulture)));

    private static string Code(int c) => c switch
    {
        0 => "nil",
        WindowsStorage.InUse => "inuse",
        WindowsStorage.NotExist => "notexist",
        < 0 => $"s0x{(uint)c:x}",
        _ => $"e{c}",
    };

    private static int ParseCode(string s) => s switch
    {
        "nil" => 0,
        _ when s.StartsWith("s0x", StringComparison.Ordinal) => unchecked((int)uint.Parse(s[3..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)),
        _ => int.Parse(s[1..], CultureInfo.InvariantCulture),
    };

    [Fact]
    public void MatchesGoWindowsBackend()
    {
        string[] lines = Golden.Lines("ext4litewin", "windows.txt");
        int cases = 0, classes = 0;
        for (int i = 0; i < lines.Length; i++)
        {
            string[] f = lines[i].Split(' ');
            if (f[0] == "class")
            {
                int c = ParseCode(f[1]);
                Assert.Equal(lines[i], $"class {f[1]} native={(WindowsStorage.NativeUnsupported(c) ? "true" : "false")} punch={(WindowsStorage.PunchUnsupported(c) ? "true" : "false")}");
                classes++;
                continue;
            }
            Assert.Equal("case", f[0]);
            var kv = new Dictionary<string, string>();
            foreach (string p in f[3..])
            {
                int eq = p.IndexOf('=');
                kv[p[..eq]] = p[(eq + 1)..];
            }
            var host = new FakeHost
            {
                Set = Ints(kv["set"]),
                Ioctl = Ints(kv["ioctl"]),
                Lock = Ints(kv["lock"]),
                Unlock = Ints(kv["unlock"]),
                Create = Ints(kv["create"]),
                CloseQ = Ints(kv["close"]),
                Write = Ints(kv["write"]),
            };
            if (kv["info"] != "-")
            {
                foreach (string s in kv["info"].Split(','))
                {
                    string[] t = s.Split(':');
                    host.Info.Enqueue((uint.Parse(t[0], CultureInfo.InvariantCulture), long.Parse(t[1], CultureInfo.InvariantCulture), int.Parse(t[2], CultureInfo.InvariantCulture)));
                }
            }
            if (kv["vol"] != "-")
            {
                foreach (string s in kv["vol"].Split(','))
                {
                    string[] t = s.Split(':');
                    host.Vol.Enqueue((uint.Parse(t[0], CultureInfo.InvariantCulture), long.Parse(t[1], CultureInfo.InvariantCulture),
                        uint.Parse(t[2], CultureInfo.InvariantCulture), uint.Parse(t[3], CultureInfo.InvariantCulture)));
                }
            }
            long off = long.Parse(kv["off"], CultureInfo.InvariantCulture);
            long n = long.Parse(kv["n"], CultureInfo.InvariantCulture);
            string res = f[2] switch
            {
                "grow" => "err=" + Code(WindowsStorage.NativeGrow(ref host, 3, off, n)),
                "alloc" => "err=" + Code(WindowsStorage.NativeAllocateRange(ref host, 3, off, n)),
                "punch" => Punch(host, off, n),
                "lock" => "err=" + Code(WindowsStorage.LockFile(ref host, 3)),
                "lockshared" => "err=" + Code(WindowsStorage.LockFileShared(ref host, 3)),
                "trylock" => "err=" + Code(WindowsStorage.TryLockExclusive(ref host, 3)),
                "trylockshared" => "err=" + Code(WindowsStorage.TryLockShared(ref host, 3)),
                "unlock" => "err=" + Code(WindowsStorage.UnlockFile(ref host, 3)),
                "remove" => Remove(host),
                "avail" => Avail(host),
                _ => throw new InvalidOperationException(f[2]),
            };
            string trace = host.Trace.Count == 0 ? "-" : string.Join(';', host.Trace);
            Assert.Equal(lines[i + 1], $"trace {trace}");
            Assert.Equal(lines[i + 2], $"result {res}");
            i += 2;
            cases++;
        }
        Assert.True(cases >= 45 && classes >= 9, $"{cases} cases, {classes} classes");
    }

    private static string Punch(FakeHost host, long off, long n)
    {
        int r = WindowsStorage.NativePunch(ref host, 3, off, n, out long lo, out long len);
        return $"lo={lo} len={len} err={Code(r)}";
    }

    private static string Remove(FakeHost host)
    {
        int set = WindowsStorage.RemoveVolumeFile(ref host, "vol", out int closeErr);
        if (set is WindowsStorage.InUse or WindowsStorage.NotExist)
        {
            return "err=" + Code(set);
        }
        var parts = new List<string>();
        if (set != 0)
        {
            parts.Add(Code(set));
        }
        if (closeErr != 0)
        {
            parts.Add(Code(closeErr));
        }
        return "err=" + (parts.Count == 0 ? "nil" : string.Join('+', parts));
    }

    private static string Avail(FakeHost host)
    {
        int st = WindowsStorage.AvailBytes(ref host, 3, out ulong a);
        return $"avail={a} err={Code(st)}";
    }
}
