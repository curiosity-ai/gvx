// Replays tests/golden/ext4litedarwin/darwin.txt (oracle/ext4litedarwinshadow):
// the Go functions of storage_darwin.go ran on Linux against a scripted fake
// of the macOS host calls. The C# port runs each script against the same
// fake and must make the same calls and return the same results.

using System.Globalization;
using Gvx.Sentry.Fsimpl.Ext4lite;

namespace Gvx.Tests;

public sealed class Ext4liteDarwinStorageTests
{
    private sealed class FakeHost : IDarwinStorageHost
    {
        public long Page;
        public ulong Avail;
        public int AvailErr;
        public Queue<(long Size, long Blocks, int Errno)> FstatQ = new();
        public (long Size, long Blocks, int Errno) LastFstat;
        public Queue<int> Fcntl = new();
        public Queue<int> Ftrunc = new();
        public Queue<int> Falloc = new();
        public Queue<int> Write = new();
        public List<string> Trace = [];

        private static int Pop(Queue<int> q) => q.Count == 0 ? 0 : -q.Dequeue();

        public int Fstat(int fd, out long size, out long blocks)
        {
            Trace.Add("fstat");
            if (FstatQ.Count > 0)
            {
                LastFstat = FstatQ.Dequeue();
            }
            size = 0;
            blocks = 0;
            if (LastFstat.Errno != 0)
            {
                return -LastFstat.Errno;
            }
            size = LastFstat.Size;
            blocks = LastFstat.Blocks;
            return 0;
        }

        public int Preallocate(int fd, uint flags, int posmode, long length)
        {
            Trace.Add($"fcntl 42 {flags} {posmode} 0 {length}");
            return Pop(Fcntl);
        }

        public int Ftruncate(int fd, long size)
        {
            Trace.Add($"ftruncate {size}");
            return Pop(Ftrunc);
        }

        public int Fallocate(int fd, int mode, long off, long length)
        {
            Trace.Add($"fallocate {mode} {off} {length}");
            return Pop(Falloc);
        }

        public long Pagesize() => Page;

        public int WriteAt(int fd, ReadOnlySpan<byte> p, long off)
        {
            Trace.Add($"write {off} {p.Length}");
            Assert.True(!p.ContainsAnyExcept((byte)0), "nonzero write");
            return Pop(Write);
        }

        public bool AvailBytes(int fd, out ulong avail)
        {
            Trace.Add("avail");
            avail = AvailErr != 0 ? 0 : Avail;
            return AvailErr == 0;
        }
    }

    private static Queue<int> Ints(string v) =>
        new(v == "-" ? [] : v.Split(',').Select(x => int.Parse(x, CultureInfo.InvariantCulture)));

    [Fact]
    public void MatchesGoDarwinBackend()
    {
        string[] lines = Golden.Lines("ext4litedarwin", "darwin.txt");
        int cases = 0, classes = 0;
        for (int i = 0; i < lines.Length; i++)
        {
            string[] f = lines[i].Split(' ');
            if (f[0] == "class")
            {
                int e = int.Parse(f[1], CultureInfo.InvariantCulture);
                Assert.Equal(lines[i], $"class {e} native={(DarwinStorage.NativeUnsupported(-e) ? "true" : "false")} punch={(DarwinStorage.PunchUnsupported(-e) ? "true" : "false")}");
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
            string[] av = kv["avail"].Split(':');
            var host = new FakeHost
            {
                Page = long.Parse(kv["page"], CultureInfo.InvariantCulture),
                Avail = ulong.Parse(av[0], CultureInfo.InvariantCulture),
                AvailErr = int.Parse(av[1], CultureInfo.InvariantCulture),
                Fcntl = Ints(kv["fcntl"]),
                Ftrunc = Ints(kv["ftruncate"]),
                Falloc = Ints(kv["fallocate"]),
                Write = Ints(kv["write"]),
            };
            if (kv["fstat"] != "-")
            {
                foreach (string s in kv["fstat"].Split(','))
                {
                    string[] t = s.Split(':');
                    host.FstatQ.Enqueue((long.Parse(t[0], CultureInfo.InvariantCulture), long.Parse(t[1], CultureInfo.InvariantCulture), int.Parse(t[2], CultureInfo.InvariantCulture)));
                }
            }
            long off = long.Parse(kv["off"], CultureInfo.InvariantCulture);
            long n = long.Parse(kv["n"], CultureInfo.InvariantCulture);
            string res = f[2] switch
            {
                "grow" => $"err={-DarwinStorage.NativeGrow(ref host, 3, off, n)}",
                "alloc" => $"err={-DarwinStorage.NativeAllocateRange(ref host, 3, off, n)}",
                "punch" => Punch(host, off, n),
                "gran" => $"gran={DarwinStorage.PunchGranularity(ref host)}",
                _ => throw new InvalidOperationException(f[2]),
            };
            string trace = host.Trace.Count == 0 ? "-" : string.Join(';', host.Trace);
            Assert.Equal(lines[i + 1], $"trace {trace}");
            Assert.Equal(lines[i + 2], $"result {res}");
            i += 2;
            cases++;
        }
        Assert.True(cases >= 30 && classes >= 9, $"{cases} cases, {classes} classes");
    }

    private static string Punch(FakeHost host, long off, long n)
    {
        int r = DarwinStorage.NativePunch(ref host, 3, off, n, out long lo, out long len);
        return $"lo={lo} len={len} err={-r}";
    }
}
