// Replays tests/golden/hostfskqueue/synced.txt (oracle/golden_hostfskqueue.go):
// the bookkeeping of the macOS kqueue watcher backend of
// pkg/sentry/fsimpl/hostfs (watcher_darwin.go) over a scripted kernel. The
// fake below is a twin of oracle/kqfakeunix, and the scenarios are twins of
// oracle/hostfskqueueshadow/emit.go.

using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Tests;

public sealed class HostfsKqueueGoldenTests
{
    private struct HostFile
    {
        public int Dev;
        public ulong Ino;
        public long Size;
        public long Mtim;
        public Errno Err;
    }

    /// <summary>The scripted kernel (oracle/kqfakeunix).</summary>
    private sealed class FakeKq : IKqHost
    {
        public readonly Dictionary<int, Dictionary<string, HostFile>> Dirs = [];
        public readonly Dictionary<int, string> Labels = [];
        public readonly Dictionary<int, HostFile> Open = [];
        public int Next = 1000;
        public readonly Dictionary<int, Errno> FailKevent = [];
        public int IntrKevent;
        public readonly Dictionary<int, Errno> FailFstat = [];
        public bool Quiet;
        public SortedDictionary<string, int> Counts = new(StringComparer.Ordinal);
        public List<string> Log = [];
        private List<string> _closed = [];
        public readonly HashSet<int> ClosedFiles = [];

        private string Label(int fd) => Labels.TryGetValue(fd, out string? l) ? l : fd.ToString(System.Globalization.CultureInfo.InvariantCulture);

        public void Logf(string kind, string s)
        {
            if (Quiet)
            {
                Counts[kind] = Counts.GetValueOrDefault(kind) + 1;
                return;
            }
            Log.Add(s);
        }

        public void Note(string s) => Logf("note", s);

        public List<string> Flush()
        {
            List<string> outp = Log;
            _closed.Sort(StringComparer.Ordinal);
            int n = _closed.Count;
            if (n > 16)
            {
                outp.Add($"close {n} descriptors");
            }
            else if (n > 0)
            {
                outp.Add("close " + string.Join(' ', _closed));
            }
            if (Quiet)
            {
                var parts = new List<string>();
                foreach ((string k, int v) in Counts)
                {
                    parts.Add($"{k}={v}");
                }
                if (parts.Count > 0)
                {
                    outp.Add("counts " + string.Join(' ', parts));
                }
                Counts = new(StringComparer.Ordinal);
            }
            Log = [];
            _closed = [];
            return outp;
        }

        public Errno Kqueue(out int kq)
        {
            kq = Next++;
            Labels[kq] = "kq";
            Logf("kqueue", "kqueue -> kq");
            Logf("cloexec", "cloexec kq");
            return Errno.NOERRNO;
        }

        public Errno Kevent(int kq, ReadOnlySpan<KeventT> changes, Span<KeventT> events, long timeoutNs, out int n)
        {
            n = 0;
            Assert.Equal(0, events.Length);
            var parts = new List<string>();
            Errno fail = Errno.NOERRNO;
            foreach (KeventT c in changes)
            {
                parts.Add($"{Label((int)c.Ident)}/{c.Filter}/0x{c.Flags:x}/0x{c.Fflags:x}");
                if (c.Filter == -4 && FailKevent.Remove((int)c.Ident, out Errno e))
                {
                    fail = e;
                }
            }
            string head = $"kevent {Label(kq)} [{string.Join(' ', parts)}]";
            if (IntrKevent > 0)
            {
                IntrKevent--;
                Logf("kevent", $"{head} -> errno 4");
                return Errno.EINTR;
            }
            if (fail != Errno.NOERRNO)
            {
                Logf("kevent", $"{head} -> errno {(int)fail}");
                return fail;
            }
            Logf("kevent", $"{head} -> 0");
            return Errno.NOERRNO;
        }

        public Errno Openat(int dirfd, string name, int flags, out int fd)
        {
            fd = -1;
            if (!Dirs.TryGetValue(dirfd, out var d) || !d.TryGetValue(name, out HostFile f))
            {
                f = new HostFile { Err = Errno.ENOENT };
            }
            if (f.Err != Errno.NOERRNO)
            {
                Logf("openat", $"openat {Label(dirfd)} \"{name}\" 0x{flags:x} -> errno {(int)f.Err}");
                return f.Err;
            }
            fd = Next++;
            Labels[fd] = $"f{fd - 1000}";
            Open[fd] = f;
            Logf("openat", $"openat {Label(dirfd)} \"{name}\" 0x{flags:x} -> {Label(fd)}");
            return Errno.NOERRNO;
        }

        public Errno Fstat(int fd, out int dev, out ulong ino, out long size, out long mtime)
        {
            (dev, ino, size, mtime) = (0, 0, 0, 0);
            if (FailFstat.TryGetValue(fd, out Errno e))
            {
                Logf("fstat", $"fstat {Label(fd)} -> errno {(int)e}");
                return e;
            }
            HostFile f = Open.GetValueOrDefault(fd);
            (dev, ino, size, mtime) = (f.Dev, f.Ino, f.Size, f.Mtim);
            Logf("fstat", $"fstat {Label(fd)} -> ok");
            return Errno.NOERRNO;
        }

        public void Close(int fd)
        {
            if (Quiet)
            {
                Counts["close"] = Counts.GetValueOrDefault("close") + 1;
            }
            else
            {
                _closed.Add(Label(fd));
            }
            Open.Remove(fd);
        }

        public void CloseFile(int fd) => ClosedFiles.Add(fd);
    }

    /// <summary>A watch entry of the emitter.</summary>
    private sealed class Entry(Scenario s, string name, bool isDir, int pin, ulong id, ulong seq) : IKqWatched
    {
        public readonly string Name = name;
        public bool Dead;
        public int Pin = pin;
        public bool HasParent = true;

        // The descriptor that a successful open of the watched file returns, or -1 for a failed lookup.
        public int FileFd = -1;

        public bool IsDir { get; } = isDir;

        public bool IsDead => Dead;

        public ulong Seq { get; } = seq;

        public int PinHandle => Pin;

        public HostID SelfId { get; } = new(1, id);

        public object? KqData { get; set; }

        public Errno OpenSelfFile(out int fd)
        {
            fd = -1;
            if (!HasParent)
            {
                return HostfsErrorsInvalid;
            }
            if (FileFd < 0)
            {
                s.Fake.Note($"lookupIn . {Name} -> enoent");
                return Errno.ENOENT;
            }
            s.Fake.Note($"lookupIn . {Name} -> ok");
            fd = FileFd;
            s.Fake.Labels[fd] = "file:" + Name;
            return Errno.NOERRNO;
        }

        public void ScheduleRetry() => s.Fake.Note("retry " + Name);

        public void Rescan() => s.Fake.Note("rescan " + Name);
    }

    private static readonly Errno HostfsErrorsInvalid = HostfsErrors.ErrInvalid;

    private static readonly Errno HostfsErrorsClosed = HostfsErrors.ErrClosed;

    private sealed class Scenario
    {
        public readonly StringBuilder Out = new();
        public FakeKq Fake = new();
        public Dictionary<string, Entry> Entries = new(StringComparer.Ordinal);
        public KqBackend Be = null!;
        private ulong _seq;

        private void P(string s) => Out.Append(s).Append('\n');

        private static string ErrText(Errno err)
        {
            if (err == Errno.NOERRNO)
            {
                return "ok";
            }
            if (err == HostfsErrorsClosed)
            {
                return "closed";
            }
            if (err == HostfsErrorsInvalid)
            {
                return "invalid";
            }
            return $"errno {(int)err}";
        }

        private void State()
        {
            var fb = Be.FallbackForTest().Select(e => ((Entry)e).Name).ToList();
            fb.Sort(StringComparer.Ordinal);
            var names = Entries.Keys.ToList();
            names.Sort(StringComparer.Ordinal);
            var parts = new List<string>();
            foreach (string n in names)
            {
                if (Entries[n].KqData is not KqBackend.KqState st)
                {
                    parts.Add(n + "=-");
                    continue;
                }
                string self = st.Self is null ? "-" : Fake.Labels.GetValueOrDefault(st.Self.Fd, "");
                var kids = st.Children.Select(kv => kv.Key + ":" + Fake.Labels.GetValueOrDefault(kv.Value.Fd, "")).ToList();
                kids.Sort(StringComparer.Ordinal);
                if (kids.Count > 8)
                {
                    kids = [$"{kids.Count} children"];
                }
                parts.Add($"{n}={self}[{string.Join(',', kids)}]");
            }
            P($"  state regs={Be.KqueueRegistrations()} fallback=[{string.Join(',', fb)}] idle={(Be.Idle ? "true" : "false")} {string.Join(' ', parts)}");
        }

        private void Flush()
        {
            foreach (string l in Fake.Flush())
            {
                P("  " + l);
            }
        }

        public void Dir(int h, string label, Dictionary<string, HostFile> files)
        {
            Fake.Dirs[h] = files;
            Fake.Labels[h] = label;
        }

        public Entry NewDir(string name, int h, ulong id)
        {
            var e = new Entry(this, name, true, h, id, ++_seq);
            Entries[name] = e;
            return e;
        }

        public Entry NewFile(string name, ulong id, int fd)
        {
            var e = new Entry(this, name, false, -1, id, ++_seq) { FileFd = fd };
            Entries[name] = e;
            return e;
        }

        public void Add(Entry e)
        {
            Errno err = Be.Add(e);
            P($"add {e.Name} => {ErrText(err)}");
            Flush();
            State();
        }

        public void Remove(Entry e)
        {
            Be.Remove(e);
            P($"remove {e.Name}");
            Flush();
            State();
        }

        public void Synced(Entry e, string label, Dictionary<string, NameStat> s)
        {
            Be.Synced(e, s);
            P($"synced {e.Name} {label}");
            Flush();
            State();
        }

        public void CloseBackend(string label)
        {
            Be.Close();
            P(label);
            Flush();
            State();
        }

        public void NewBackend(string label)
        {
            Fake = new FakeKq();
            Entries = new(StringComparer.Ordinal);
            _seq = 0;
            Fake.Kqueue(out int kq);
            Be = new KqBackend(Fake, kq, () => 200_000_000);
            P($"== {label}");
            Flush();
        }

        public void Line(string s) => P(s);
    }

    private static HostFile Hf(ulong ino, long size, long mtime) => new() { Dev = 1, Ino = ino, Size = size, Mtim = mtime };

    private static Dictionary<string, NameStat> Snap(params string[] items)
    {
        var s = new Dictionary<string, NameStat>(StringComparer.Ordinal);
        foreach (string it in items)
        {
            string[] f = it.Split(':');
            var st = new NameStat
            {
                Id = new HostID(1, ulong.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture)),
                Size = long.Parse(f[3], System.Globalization.CultureInfo.InvariantCulture),
                Mtime = long.Parse(f[4], System.Globalization.CultureInfo.InvariantCulture),
                Guest = f[0],
            };
            switch (f[1])
            {
                case "r":
                    st.Kind = HostKind.Regular;
                    break;
                case "d":
                    st.Kind = HostKind.Dir;
                    break;
                case "l":
                    st.Kind = HostKind.Symlink;
                    break;
                case "h":
                    st.Kind = HostKind.Regular;
                    st.Hidden = true;
                    break;
            }
            s[f[0]] = st;
        }
        return s;
    }

    private static void Basic(Scenario sc)
    {
        sc.NewBackend("basic");
        sc.Dir(100, "d1", new()
        {
            ["."] = Hf(10, 0, 0),
            ["a"] = Hf(11, 1, 5),
            ["b"] = Hf(12, 2, 5),
            ["c"] = Hf(13, 3, 5),
        });
        Entry e = sc.NewDir("d1", 100, 10);
        sc.Add(e);
        sc.Synced(e, "first", Snap("a:r:11:1:5", "b:r:12:2:5", "c:h:13:3:5", "s:d:14:0:5", "l:l:15:0:5"));
        sc.Synced(e, "again", Snap("a:r:11:1:5", "b:r:12:2:5", "c:h:13:3:5", "s:d:14:0:5", "l:l:15:0:5"));
        Dictionary<string, HostFile> d = sc.Fake.Dirs[100];
        d["b"] = Hf(16, 2, 5);
        d["c"] = Hf(13, 3, 5);
        d["d"] = Hf(17, 9, 6);
        d["f"] = Hf(19, 1, 5);
        d.Remove("a");
        sc.Synced(e, "changes", Snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:1:5", "e:r:18:1:5", "f:r:20:1:5"));
        d["e"] = Hf(18, 1, 5);
        d["f"] = Hf(20, 1, 5);
        sc.Synced(e, "complete", Snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5"));
        d["g"] = Hf(21, 1, 5);
        d["h"] = Hf(22, 1, 5);
        sc.Fake.FailKevent[sc.Fake.Next] = Errno.ENOMEM;
        sc.Fake.FailFstat[sc.Fake.Next + 1] = Errno.EIO;
        sc.Synced(e, "failures", Snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5", "g:r:21:1:5", "h:r:22:1:5"));
        sc.Fake.IntrKevent = 1;
        sc.Synced(e, "kinds", Snap("b:d:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5", "g:r:21:1:5", "h:r:22:1:5"));
        e.Dead = true;
        sc.Synced(e, "dead", Snap());
        e.Dead = false;
        int pin = e.Pin;
        e.Pin = -1;
        sc.Synced(e, "nopin", Snap());
        e.Pin = pin;
        sc.Remove(e);
        sc.Synced(e, "removed", Snap("c:r:13:3:5"));
        sc.Remove(e);
    }

    private static void Bounds(Scenario sc)
    {
        sc.NewBackend("children bound");
        var files = new Dictionary<string, HostFile> { ["."] = Hf(10, 0, 0) };
        var items = new List<string>();
        for (int i = 0; i < 300; i++)
        {
            string n = $"n{i:D3}";
            files[n] = Hf((ulong)(1000 + i), 1, 5);
            items.Add($"{n}:r:{1000 + i}:1:5");
        }
        sc.Dir(100, "d1", files);
        Entry e = sc.NewDir("d1", 100, 10);
        sc.Add(e);
        sc.Fake.Quiet = true;
        sc.Synced(e, "300 files", Snap([.. items]));
        sc.Synced(e, "300 files again", Snap([.. items]));
        sc.Synced(e, "250 files", Snap([.. items.Skip(50)]));
        sc.Fake.Quiet = false;
        sc.Remove(e);

        sc.NewBackend("registration bound");
        sc.Fake.Quiet = true;
        var es = new List<Entry>();
        for (int dn = 0; dn < 17; dn++)
        {
            var df = new Dictionary<string, HostFile> { ["."] = Hf((ulong)(10 + dn), 0, 0) };
            var it = new List<string>();
            for (int i = 0; i < 250; i++)
            {
                string n = $"n{i:D3}";
                ulong ino = (ulong)(100000 + dn * 1000 + i);
                df[n] = Hf(ino, 1, 5);
                it.Add($"{n}:r:{ino}:1:5");
            }
            int h = 100 + dn;
            sc.Dir(h, $"d{dn}", df);
            Entry de = sc.NewDir($"d{dn:D2}", h, (ulong)(10 + dn));
            es.Add(de);
            sc.Add(de);
            sc.Synced(de, "250 files", Snap([.. it]));
        }
        sc.Fake.Quiet = false;
        sc.Remove(es[0]);
        sc.Fake.Quiet = true;
        var again = sc.Fake.Dirs[116].Where(kv => kv.Key != ".").Select(kv => $"{kv.Key}:r:{kv.Value.Ino}:{kv.Value.Size}:{kv.Value.Mtim}").ToArray();
        sc.Synced(es[16], "after a removal", Snap(again));
        sc.Fake.Quiet = false;
        sc.CloseBackend("close");
    }

    private static void Files(Scenario sc)
    {
        sc.NewBackend("files");
        Entry x = sc.NewFile("x", 30, 7_000);
        sc.Add(x);
        Entry missing = sc.NewFile("y", 31, -1);
        sc.Add(missing);
        Entry root = sc.NewFile("root", 32, -1);
        root.HasParent = false;
        sc.Add(root);
        sc.Synced(x, "file", Snap("q:r:1:1:1"));
        sc.Remove(missing);
        sc.Remove(x);
        sc.Line($"  file x closed={(sc.Fake.ClosedFiles.Contains(7_000) ? "true" : "false")}");
        sc.Remove(root);
    }

    private static void Errors(Scenario sc)
    {
        sc.NewBackend("errors");
        sc.Dir(100, "d1", new() { ["."] = new HostFile { Err = Errno.EACCES } });
        Entry e = sc.NewDir("d1", 100, 10);
        sc.Add(e);
        sc.Dir(101, "d2", new() { ["."] = Hf(11, 0, 0) });
        Entry e2 = sc.NewDir("d2", 101, 11);
        sc.Fake.FailKevent[sc.Fake.Next] = Errno.EBADF;
        sc.Add(e2);
        sc.Fake.IntrKevent = 2;
        sc.Add(e2);
        sc.Dir(102, "d3", new() { ["."] = Hf(12, 0, 0), ["a"] = Hf(13, 1, 1) });
        Entry e3 = sc.NewDir("d3", 102, 12);
        sc.Add(e3);
        sc.Synced(e3, "one", Snap("a:r:13:1:1"));
        sc.CloseBackend("close");
        sc.Dir(103, "d4", new() { ["."] = Hf(14, 0, 0) });
        Entry e4 = sc.NewDir("d4", 103, 14);
        sc.Add(e4);
        sc.Synced(e3, "closed", Snap("a:r:13:1:1", "b:r:14:1:1"));
        sc.CloseBackend("close again");
    }

    [Fact]
    public void ReplaysTheOracle()
    {
        var sc = new Scenario();
        Basic(sc);
        Bounds(sc);
        Files(sc);
        Errors(sc);
        string[] want = Golden.Lines("hostfskqueue", "synced.txt");
        string[] got = sc.Out.ToString().TrimEnd('\n').Split('\n');
        for (int i = 0; i < Math.Min(want.Length, got.Length); i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}:\nwant {want[i]}\n got {got[i]}");
        }
        Assert.Equal(want.Length, got.Length);
    }
}
