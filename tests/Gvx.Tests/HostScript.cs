// Runs the host I/O scripts of oracle/golden_hostscript.go against the C#
// port and compares every result line. The scripts use real pipes,
// socketpairs, temporary files, and memfds on the test host, so they run on
// Linux only.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Tests;

internal delegate string HostOp(HostScript s, string[] args);

internal sealed class HostScript : IDisposable
{
    public string Dir { get; private set; } = NewDir();

    public Dictionary<string, FD> Fds { get; } = [];

    public Dictionary<string, object> Extra { get; } = [];

    private int _tmp;

    private static string NewDir() => Directory.CreateTempSubdirectory("gvx-test-host-").FullName;

    // An empty slot acts as a closed descriptor, as in the oracle.
    public FD Fd(string name) => Fds.TryGetValue(name, out FD? f) ? f : FD.New(-1);

    public int Raw(string name) => (int)Fd(name).FD;

    public void Put(string name, long fd) => Set(name, FD.New(fd));

    public void Set(string name, FD fd)
    {
        if (Fds.TryGetValue(name, out FD? old))
        {
            old.Close();
        }
        Fds[name] = fd;
    }

    public void Dispose()
    {
        foreach (string n in Fds.Keys.Order(StringComparer.Ordinal))
        {
            Fds[n].Close();
        }
        Fds.Clear();
        foreach (object v in Extra.Values)
        {
            (v as IDisposable)?.Dispose();
        }
        Extra.Clear();
        try
        {
            Directory.Delete(Dir, true);
        }
        catch (IOException)
        {
        }
    }

    private void Reset()
    {
        Dispose();
        Dir = NewDir();
    }

    /// <summary>Formats an Errno as the oracle's hostErr does.</summary>
    public static string Err(Errno e) => e == Errno.NOERRNO ? "0" : e == GoErr.EOF ? "EOF" : ((uint)e).ToString(CultureInfo.InvariantCulture);

    /// <summary>Formats a raw call result (negated errno) as an error.</summary>
    public static string ErrOf(long r) => r >= 0 ? "0" : ((uint)-r).ToString(CultureInfo.InvariantCulture);

    public static byte[] Pattern(int n, int seed)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(seed * 131 + i * 7 + (i >> 8));
        }
        return b;
    }

    public static string Digest(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b)[..8]);

    public static int Atoi(string s) =>
        s.StartsWith("0x", StringComparison.Ordinal) ? Convert.ToInt32(s[2..], 16)
        : s.StartsWith("0o", StringComparison.Ordinal) ? Convert.ToInt32(s[2..], 8)
        : int.Parse(s, CultureInfo.InvariantCulture);

    public static bool IsX64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    public const int OCloexec = 0x80000;
    public const int ONonblock = 0x800;
    public static int ODirectory => IsX64 ? 0x10000 : 0x4000;

    /// <summary>Runs golden/&lt;pkg&gt;/&lt;file&gt; with the common ops plus extra.</summary>
    public static void Run(string pkg, string file, Dictionary<string, HostOp>? extra = null, Func<string, string, string>? adjustWant = null)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "host scripts record Linux behavior");
        var ops = new Dictionary<string, HostOp>(Common);
        if (extra is not null)
        {
            foreach (var (k, v) in extra)
            {
                ops[k] = v;
            }
        }
        using var s = new HostScript();
        int n = 0;
        foreach (string line in Golden.Lines(pkg, file))
        {
            int bar = line.LastIndexOf(" | ", StringComparison.Ordinal);
            string cmd = line[..bar];
            string want = line[(bar + 3)..];
            string[] f = cmd.Split(' ');
            if (f[0] == "reset")
            {
                s.Reset();
                continue;
            }
            Assert.True(ops.TryGetValue(f[0], out HostOp? op), $"unknown op {f[0]}");
            if (adjustWant is not null)
            {
                want = adjustWant(cmd, want);
            }
            string got = op(s, f[1..]);
            Assert.True(want == got, $"line {n + 1}: {cmd}\n  want: {want}\n  got:  {got}");
            n++;
        }
        Assert.True(n > 0);
    }

    private static readonly Dictionary<string, HostOp> Common = new()
    {
        ["pipe"] = (s, a) =>
        {
            int flags = OCloexec | (a.Length > 2 && a[2] == "nb" ? ONonblock : 0);
            int r = Posix.Pipe2(flags, out int rd, out int wr);
            if (r < 0)
            {
                return ErrOf(r);
            }
            s.Put(a[0], rd);
            s.Put(a[1], wr);
            return "0";
        },
        ["spair"] = (s, a) =>
        {
            int typ = a[2] switch { "stream" => 1, "dgram" => 2, _ => 5 } | OCloexec;
            if (a.Length > 3 && a[3] == "nb")
            {
                typ |= ONonblock;
            }
            int r = Posix.Socketpair(1, typ, 0, out int x, out int y);
            if (r < 0)
            {
                return ErrOf(r);
            }
            s.Put(a[0], x);
            s.Put(a[1], y);
            return "0";
        },
        ["setnb"] = (s, a) =>
        {
            int fl = Posix.Fcntl(s.Raw(a[0]), 3, 0);
            return fl < 0 ? ErrOf(fl) : ErrOf(Posix.Fcntl(s.Raw(a[0]), 4, fl | ONonblock));
        },
        ["shutdown"] = (s, a) => ErrOf(Posix.Shutdown(s.Raw(a[0]), a[1] switch { "rd" => 0, "wr" => 1, _ => 2 })),
        ["mkfile"] = (s, a) =>
        {
            File.WriteAllBytes(Path.Combine(s.Dir, a[0]), Pattern(Atoi(a[2]), Atoi(a[1])));
            return "0";
        },
        ["mkdir"] = (s, a) =>
        {
            Directory.CreateDirectory(Path.Combine(s.Dir, a[0]));
            return "0";
        },
        ["exists"] = (s, a) => Path.Exists(Path.Combine(s.Dir, a[0])) || IsLink(Path.Combine(s.Dir, a[0])) ? "true" : "false",

        // pkg/fd.
        ["tmp"] = (s, a) =>
        {
            string path = Path.Combine(s.Dir, $"tmp{s._tmp++}");
            using SafeFileHandle h = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
            Errno err = FD.NewFromFile(h, out FD nf);
            if (err != Errno.NOERRNO)
            {
                return Err(err);
            }
            s.Set(a[0], nf);
            return "0";
        },
        ["write"] = (s, a) =>
        {
            Errno err = s.Fd(a[0]).Write(Pattern(Atoi(a[2]), Atoi(a[1])), out long n);
            return $"{n} {Err(err)}";
        },
        ["read"] = (s, a) =>
        {
            var b = new byte[Atoi(a[1])];
            Errno err = s.Fd(a[0]).Read(b, out long n);
            return $"{n} {Err(err)} {Digest(b.AsSpan(0, (int)n))}";
        },
        ["readat"] = (s, a) =>
        {
            var b = new byte[Atoi(a[1])];
            Errno err = s.Fd(a[0]).ReadAt(b, Atoi(a[2]), out long n);
            return $"{n} {Err(err)} {Digest(b.AsSpan(0, (int)n))}";
        },
        ["writeat"] = (s, a) =>
        {
            Errno err = s.Fd(a[0]).WriteAt(Pattern(Atoi(a[2]), Atoi(a[1])), Atoi(a[3]), out long n);
            return $"{n} {Err(err)}";
        },
        ["close"] = (s, a) => Err(s.Fd(a[0]).Close()),
        ["release"] = (s, a) =>
        {
            long raw = s.Fd(a[0]).Release();
            return raw < 0 ? "-1" : ErrOf(Posix.Close((int)raw));
        },
        ["valid"] = (s, a) => s.Fd(a[0]).FD >= 0 ? "true" : "false",
        ["file"] = (s, a) =>
        {
            Errno err = s.Fd(a[0]).File(out SafeFileHandle? h);
            if (err != Errno.NOERRNO)
            {
                return Err(err);
            }
            using (h)
            {
                err = FD.NewFromFile(h!, out FD nf);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                s.Set(a[1], nf);
            }
            return "0";
        },
        ["open"] = (s, a) =>
        {
            Errno err = FD.Open(Path.Combine(s.Dir, a[1]), Atoi(a[2]), (uint)Atoi(a[3]), out FD? f);
            if (err != Errno.NOERRNO)
            {
                return Err(err);
            }
            s.Set(a[0], f!);
            return "0";
        },
        ["dir"] = (s, a) =>
        {
            Errno err = FD.Open(s.Dir, ODirectory, 0, out FD? f);
            if (err != Errno.NOERRNO)
            {
                return Err(err);
            }
            s.Set(a[0], f!);
            return "0";
        },
        ["openat"] = (s, a) =>
        {
            Errno err = FD.OpenAt(s.Fd(a[1]), a[2], Atoi(a[3]), (uint)Atoi(a[4]), out FD? f);
            if (err != Errno.NOERRNO)
            {
                return Err(err);
            }
            s.Set(a[0], f!);
            return "0";
        },
        ["hh"] = (s, a) =>
        {
            try
            {
                s.Extra[a[0]] = new HostHandleSlot(HostHandle.OpenHostPath(Path.Combine(s.Dir, a[1]), Atoi(a[2]), (uint)Atoi(a[3])));
                return "0";
            }
            catch (HostHandleException e)
            {
                return HHErr(e);
            }
        },
        ["hhreadat"] = (s, a) =>
        {
            var b = new byte[Atoi(a[1])];
            Errno err = H(s, a[0]).ReadAt(b, Atoi(a[2]), out long n);
            return $"{n} {Err(err)} {Digest(b.AsSpan(0, (int)Math.Max(n, 0)))}";
        },
        ["hhwriteat"] = (s, a) =>
        {
            Errno err = H(s, a[0]).WriteAt(Pattern(Atoi(a[2]), Atoi(a[1])), Atoi(a[3]), out long n);
            return $"{n} {Err(err)}";
        },
        ["hhdup"] = (s, a) =>
        {
            try
            {
                s.Extra[a[1]] = new HostHandleSlot(H(s, a[0]).Dup());
                return "0";
            }
            catch (HostHandleException e)
            {
                return HHErr(e);
            }
        },
        ["hhclose"] = (s, a) =>
        {
            try
            {
                H(s, a[0]).Close();
                return "0";
            }
            catch (HostHandleException e)
            {
                return HHErr(e);
            }
        },
        ["hhrelease"] = (s, a) => H(s, a[0]).TryRelease(out long raw) ? ErrOf(Posix.Close((int)raw)) : "closed",
        ["hhrawvalid"] = (s, a) => H(s, a[0]).TryRawHandle(out _) ? "0" : "closed",
    };

    private static bool IsLink(string p) => new FileInfo(p).LinkTarget is not null;

    private static HostHandle H(HostScript s, string name) => ((HostHandleSlot)s.Extra[name]).H;

    private static string HHErr(HostHandleException e) => e.Errno == Errno.NOERRNO ? "closed" : Err(e.Errno);

    private sealed class HostHandleSlot(HostHandle h) : IDisposable
    {
        public HostHandle H => h;

        public void Dispose() => h.Close();
    }
}
