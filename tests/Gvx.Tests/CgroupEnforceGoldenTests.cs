// Replays tests/golden/cgroupenforce (oracle/syscallsgolden/
// cgroup_enforce_golden_test.go): scripts that set cpu.max and memory.max
// through real syscalls, burn CPU or allocate memory on a deterministic
// scheduler, and record throttling, OOM kills, and the cgroup files.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

[Collection(StraceCollection.Name)]
public sealed class CgroupEnforceGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    public static TheoryData<string> Scripts()
    {
        var d = new TheoryData<string>();
        foreach (string l in Golden.Lines("cgroupenforce", "cgroupenforce.txt"))
        {
            if (l.StartsWith("# ", StringComparison.Ordinal))
            {
                d.Add(l[2..]);
            }
        }
        return d;
    }

    private static Errno Open(KTask t, string path, uint flags, out FileDescription? fd)
    {
        var root = t.FSContext().RootDirectory();
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
            var opts = new OpenOptions { Flags = flags };
            return t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out fd);
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private static Errno ReadFile(KTask t, string path, out string text)
    {
        text = "";
        Errno err = Open(t, path, (uint)Linux.O_RDONLY, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var output = new List<byte>();
            var buf = new byte[4096];
            while (true)
            {
                Errno rerr = fd!.Read(t, IOSequence.OfBytes(buf), default, out long n);
                output.AddRange(buf.AsSpan(0, (int)n).ToArray());
                if (n == 0 || rerr != Errno.NOERRNO)
                {
                    break;
                }
            }
            text = Encoding.UTF8.GetString([.. output]);
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef(t);
        }
    }

    private static Errno WriteFile(KTask t, string path, string text, out long n)
    {
        n = 0;
        Errno err = Open(t, path, (uint)Linux.O_WRONLY, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return fd!.Write(t, IOSequence.OfBytes(Encoding.UTF8.GetBytes(text)), default, out n);
        }
        finally
        {
            fd!.DecRef(t);
        }
    }

    private static readonly System.Text.RegularExpressions.Regex s_rss = new("anon-rss:[0-9]+kB");

    private static string ErrLine(Errno err) => string.Create(CultureInfo.InvariantCulture, $"err {KTask.ExtractErrno(err)}");

    // Runs one line of the cgroup scripts, or returns false (Go: cgOp).
    private static bool CgOp(SyscallsTestFixture f, string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        ulong Num(int i) => fs[i].StartsWith('$') ? f.Var(fs[i][1..]) : ulong.Parse(fs[i].StartsWith("0x", StringComparison.Ordinal) ? fs[i][2..] : fs[i],
            fs[i].StartsWith("0x", StringComparison.Ordinal) ? NumberStyles.HexNumber : NumberStyles.Integer, CultureInfo.InvariantCulture);
        switch (fs[0])
        {
            case "sleep":
                // Freed pages leave the memory usage once the releaser ran,
                // as in Go's bubble before time advances.
                f.Sched!.Sleep((long)Num(1), () =>
                {
                    f.Quiesce();
                    f.K.MemoryFile()!.WaitReleaserIdle();
                });
                f.Quiesce();
                break;
            case "cat":
            {
                string text = "";
                Errno err = Errno.NOERRNO;
                f.Run(1, t => err = ReadFile(t, fs[1], out text));
                if (err != Errno.NOERRNO)
                {
                    f.Out.Add(ErrLine(err));
                    break;
                }
                if (text.EndsWith('\n'))
                {
                    text = text[..^1];
                }
                foreach (string l in text.Split('\n'))
                {
                    f.Out.Add("| " + l);
                }
                break;
            }
            case "wr":
            {
                string text = string.Join(' ', fs[2..]);
                Errno err = Errno.NOERRNO;
                long n = 0;
                f.Run(1, t => err = WriteFile(t, fs[1], text, out n));
                f.Out.Add(err != Errno.NOERRNO ? ErrLine(err) : string.Create(CultureInfo.InvariantCulture, $"wrote {n}"));
                f.Quiesce();
                break;
            }
            case "mkdir":
            case "rmdir":
            {
                Errno err = Errno.NOERRNO;
                f.Run(1, t =>
                {
                    var root = t.FSContext().RootDirectory();
                    try
                    {
                        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(fs[1])) };
                        if (fs[0] == "mkdir")
                        {
                            var opts = new MkdirOptions { Mode = (FileMode)0x1ED };
                            err = t.Kernel().VFS().MkdirAt(t, t.Credentials(), ref pop, ref opts);
                        }
                        else
                        {
                            err = t.Kernel().VFS().RmdirAt(t, t.Credentials(), ref pop);
                        }
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                });
                f.Out.Add(err != Errno.NOERRNO ? ErrLine(err) : "ok");
                break;
            }
            case "touch":
            {
                // The task itself writes, so the pages count in its memory cgroup.
                var b = new byte[Num(3)];
                ulong addr = Num(2);
                Errno err = Errno.NOERRNO;
                f.Run((int)Num(1), t => err = t.MemoryManager()!.CopyOut(t, new Addr(addr), b, default, out _));
                if (err != Errno.NOERRNO)
                {
                    f.Out.Add("fault");
                }
                f.Quiesce();
                break;
            }
            case "reportmem":
                f.K.SetReportedMemory(Num(1));
                break;
            case "klog":
            {
                var l = f.K.KernelLog();
                for (ulong seq = l.FirstSeq(); seq < l.NextSeq(); seq++)
                {
                    if (l.Lookup(seq, out var r))
                    {
                        // The resident set varies between runs in Go; it prints as N.
                        string text = s_rss.Replace(Encoding.UTF8.GetString(r.Text), "anon-rss:NkB");
                        f.Out.Add(string.Create(CultureInfo.InvariantCulture, $"k {r.Priority()} {text}"));
                    }
                }
                break;
            }
            default:
                return false;
        }
        return true;
    }

    [Theory]
    [MemberData(nameof(Scripts))]
    public void ScriptMatchesGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        string[] all = Golden.Lines("cgroupenforce", "cgroupenforce.txt");
        int start = Array.IndexOf(all, "# " + name) + 1;
        int end = start;
        while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
        {
            end++;
        }
        var golden = all[start..end];
        var f = new SyscallsTestFixture { Sched = new KernelFakeScheduler() };
        f.Init();
        try
        {
            int i = 0;
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.True(line.StartsWith("> ", StringComparison.Ordinal), $"{name} line {start + i + 1}: C# printed nothing for golden line \"{line}\"");
                int first = f.Out.Count;
                int rets = 0;
                while (i + 1 + rets < golden.Length && golden[i + 1 + rets].StartsWith("= ", StringComparison.Ordinal))
                {
                    rets++;
                }
                f.ExpectedReturns = rets;
                f.Out.Add(line);
                if (!CgOp(f, line[2..]))
                {
                    f.Out.RemoveAt(f.Out.Count - 1);
                    f.Op(line[2..]);
                }
                for (int j = first; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.Equal(golden[i], f.Out[j]);
                }
            }
        }
        finally
        {
            f.Close();
        }
    }
}
