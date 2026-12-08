// Differential tests for pkg/sentry/fsimpl/user (oracle/fsuser_golden_test.go).

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.User;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;

namespace Gvx.Tests;

public sealed class FsUserGoldenTests
{
    private sealed class FuState : IDisposable
    {
        private readonly TmpfsState _tf = new();

        public void Dispose() => _tf.Dispose();

        // Decodes a data argument (fuData in the oracle).
        internal static byte[] Data(string s)
        {
            if (s == "-")
            {
                return [];
            }
            var outb = new List<byte>();
            foreach (string seg in s.Split('+'))
            {
                if (seg.StartsWith("txt:", StringComparison.Ordinal))
                {
                    string t = seg[4..];
                    for (int i = 0; i < t.Length; i++)
                    {
                        if (t[i] != '\\')
                        {
                            outb.Add((byte)t[i]);
                            continue;
                        }
                        i++;
                        switch (t[i])
                        {
                            case 'n': outb.Add((byte)'\n'); break;
                            case 'r': outb.Add((byte)'\r'); break;
                            case 't': outb.Add((byte)'\t'); break;
                            case 's': outb.Add((byte)' '); break;
                            case '\\': outb.Add((byte)'\\'); break;
                            case 'x':
                                outb.Add(byte.Parse(t.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                                i += 2;
                                break;
                            default: throw new FormatException("bad escape in " + seg);
                        }
                    }
                }
                else if (seg.StartsWith("hex:", StringComparison.Ordinal))
                {
                    outb.AddRange(Convert.FromHexString(seg[4..]));
                }
                else if (seg.StartsWith("rep:", StringComparison.Ordinal))
                {
                    string[] p = seg.Split(':');
                    int n = int.Parse(p[1], CultureInfo.InvariantCulture);
                    byte[] b = Convert.FromHexString(p[2]);
                    for (int i = 0; i < n; i++)
                    {
                        outb.AddRange(b);
                    }
                }
                else
                {
                    throw new FormatException("bad data segment " + seg);
                }
            }
            return [.. outb];
        }

        private static string Err(UserException e) => (e is ExecutableResolveException ? "exec-err " : "err ") + e.Message;

        public string Run(string line)
        {
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            VtState? st = _tf.Vt;
            if (st is null)
            {
                return _tf.Run(line);
            }
            IContext ctx = st.Ctx;
            try
            {
                switch (f[0])
                {
                    case "ufile":
                    {
                        uint mode = Convert.ToUInt32(f[2], 8);
                        var pop = st.Pop(VtState.Bytes(f[1]), true, default);
                        var opts = new OpenOptions { Flags = (uint)(Linux.O_WRONLY | Linux.O_CREAT | Linux.O_TRUNC), Mode = new FileMode((ushort)mode) };
                        Errno err = st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref opts, out FileDescription? fd);
                        if (err != Errno.NOERRNO)
                        {
                            return VtState.Err(err);
                        }
                        try
                        {
                            byte[] data = Data(f[3]);
                            if (data.Length > 0)
                            {
                                err = fd!.PWrite(ctx, IOSequence.OfBytes(data), 0, default, out _);
                                if (err != Errno.NOERRNO)
                                {
                                    return VtState.Err(err);
                                }
                            }
                            return VtState.Err(fd!.SetStat(ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)mode } }));
                        }
                        finally
                        {
                            fd!.DecRef(ctx);
                        }
                    }
                    case "home":
                    {
                        string[] envv = f[2] == "-" ? [] : f[2].Split(',');
                        string[] outv = UserPkg.MaybeAddExecUserHome(ctx, st.Nss[st.Cur], new KUID((uint)VtState.Int(f[1])), envv);
                        return "ok " + string.Join(',', outv);
                    }
                    case "ids":
                    {
                        (KUID uid, KGID gid) = UserPkg.GetExecUIDGIDFromUser(ctx, st.Nss[st.Cur], VtState.PathArg(f[1]));
                        return string.Create(CultureInfo.InvariantCulture, $"ok uid={uid.Value} gid={gid.Value}");
                    }
                    case "pw":
                    {
                        (KUID uid, KGID gid) = UserPkg.FindUIDGIDInPasswd(new MemoryStream(Data(f[1])), VtState.PathArg(f[2]));
                        return string.Create(CultureInfo.InvariantCulture, $"ok uid={uid.Value} gid={gid.Value}");
                    }
                    case "grp":
                    {
                        KGID gid = UserPkg.FindGroupInGroupFile(new MemoryStream(Data(f[1])), VtState.PathArg(f[2]));
                        return string.Create(CultureInfo.InvariantCulture, $"ok gid={gid.Value}");
                    }
                    case "resolve":
                    {
                        static string Arg(string s) => s == "-" ? "" : VtState.PathArg(s);
                        var args = new CreateProcessArgs
                        {
                            Filename = Arg(f[1]),
                            WorkingDirectory = Arg(f[3]),
                            Envv = ["X=1"],
                            Credentials = st.Creds,
                            MountNamespace = st.Nss[st.Cur],
                        };
                        if (f[2] != "-")
                        {
                            args.Argv = [VtState.PathArg(f[2])];
                        }
                        if (f[4] != "-")
                        {
                            args.Envv = [.. args.Envv, "PATH=" + VtState.PathArg(f[4])];
                        }
                        return "ok " + UserPkg.ResolveExecutablePath(ctx, args);
                    }
                }
            }
            catch (UserException e)
            {
                return Err(e);
            }
            return _tf.Run(line);
        }
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "tmpfs needs a memfd");
        var mismatches = new List<string>();
        using var fu = new FuState();
        int n = 0;
        foreach (string line in Golden.Lines("fsuser", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got;
            try
            {
                got = fu.Run(cmd);
            }
            catch (Exception e)
            {
                got = $"exception {e.GetType().Name}: {e.Message}";
            }
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(n > 200, $"only {n} golden lines");
        Assert.True(mismatches.Count == 0, string.Join("\n", mismatches.Take(20)));
    }

    [Fact]
    public void ScannerStopsAtLongLines()
    {
        // A line of 65535 bytes plus its newline fits bufio's 64 KiB limit.
        byte[] fits = [.. Enumerable.Repeat((byte)'a', 65535), (byte)'\n', .. "w:x:7\n"u8];
        Assert.Equal(7u, UserPkg.FindGroupInGroupFile(new MemoryStream(fits), "w").Value);
        byte[] tooLong = [.. Enumerable.Repeat((byte)'a', 65536), (byte)'\n', .. "w:x:7\n"u8];
        Assert.Equal(0u, UserPkg.FindGroupInGroupFile(new MemoryStream(tooLong), "w").Value);
    }
}
