// Differential tests for Gvx.Fsutil (Go: pkg/fsutil) against tests/golden/fsutil.

using System.Globalization;
using Gvx.Errors;
using Gvx.Fsutil;
using Gvx.Interop;
using FS = Gvx.Fsutil.Fsutil;

namespace Gvx.Tests;

public sealed class FsutilGoldenTests
{
    private static string Oct(uint v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);

    private static string Name(string s) => s.StartsWith('@') ? new string('x', HostScript.Atoi(s[1..])) : s;

    internal static readonly Dictionary<string, HostOp> Ops = new()
    {
        ["dirnames"] = (s, a) =>
        {
            Errno e = FS.DirentNames(s.Raw(a[0]), out List<ByteString> names);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            string[] n = [.. names.Select(x => x.ToString()).Order(StringComparer.Ordinal)];
            return $"{n.Length} {string.Join(',', n)}";
        },
        ["statat"] = (s, a) =>
        {
            Errno e = FS.StatAt(s.Raw(a[0]), Name(a[1]), out Stat st);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            uint fmt = st.Mode & 0xF000;
            return fmt != 0x8000 ? Oct(fmt) : $"{Oct(fmt)} {Oct(st.Mode & 0xFFF & ~0x12u)} {st.Size} {st.Nlink}";
        },
        ["mtimeat"] = (s, a) =>
        {
            Errno e = FS.StatAt(s.Raw(a[0]), Name(a[1]), out Stat st);
            return e != Errno.NOERRNO ? HostScript.Err(e) : $"{st.Mtim.Sec}.{st.Mtim.Nsec:D9}";
        },
        ["renameat"] = (s, a) => HostScript.Err(FS.RenameAt2(s.Raw(a[0]), a[1], s.Raw(a[2]), a[3], (uint)HostScript.Atoi(a[4]))),
        ["utimens"] = (s, a) =>
        {
            var ts = new Timespec { Sec = HostScript.Atoi(a[2]), Nsec = HostScript.Atoi(a[3]) };
            return HostScript.Err(FS.Utimensat(s.Raw(a[0]), a[1] == "-" ? "" : a[1], [ts, ts], HostScript.Atoi(a[4])));
        },
    };

    [Fact]
    public void Script() => HostScript.Run("fsutil", "script.txt", Ops);

    private struct Collect : IDirentHandler
    {
        public List<string> Out;

        public readonly void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen) =>
            Out.Add($"{ino}/{off}/{ftype}/{Convert.ToHexStringLower(name)}/{reclen}");
    }

    [Fact]
    public void ParseDirents()
    {
        int n = 0;
        foreach (string line in Golden.Lines("fsutil", "dirents.txt"))
        {
            int bar = line.IndexOf(" | ", StringComparison.Ordinal);
            byte[] buf = Convert.FromHexString(line[..bar]);
            var c = new Collect { Out = [] };
            FS.ParseDirents(buf, ref c);
            Assert.Equal(line[(bar + 3)..], string.Join(' ', c.Out));
            n++;
        }
        Assert.True(n > 20);
        Assert.Equal(280, FS.UnixDirentMaxSize);
        _ = CultureInfo.InvariantCulture;
    }

    [Fact]
    public void ParseDirentsDoesNotAllocate()
    {
        byte[] buf = Convert.FromHexString(Golden.Lines("fsutil", "dirents.txt")[2].Split(' ')[0]);
        var counter = new Counter();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                FS.ParseDirents(buf, ref counter);
            }
        });
        Assert.Equal(0, bytes);
        Assert.True(counter.N > 0);
    }

    private struct Counter : IDirentHandler
    {
        public int N;

        public void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen) => N++;
    }
}
