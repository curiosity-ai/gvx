// Replays tests/golden/fdhelpers/scripts.txt, written by
// oracle/golden_fdhelpers.go from the real devtmpfs, fsconfigfd, mountfd,
// ebpffd, and fdcollector code on top of the tmpfs interpreter.

using System.Globalization;
using Gvx.Abi;
using Gvx.Ebpf;
using Gvx.Errors;
using Gvx.Sentry.Fdcollector;
using Gvx.Sentry.Fsimpl.Ebpffd;
using Gvx.Sentry.Fsimpl.Fsconfigfd;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using DevtmpfsPkg = Gvx.Sentry.Fsimpl.Devtmpfs.Devtmpfs;
using DevtmpfsType = Gvx.Sentry.Fsimpl.Devtmpfs.FilesystemType;
using FsconfigFd = Gvx.Sentry.Fsimpl.Fsconfigfd.Fd;
using MountFd = Gvx.Sentry.Fsimpl.Mountfd.Fd;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Tests;

public sealed class FdhelpersGoldenTests
{
    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string Err(Errno e) => VtState.Err(e);

    private static string Runs(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            return "-";
        }
        var parts = new List<string>();
        for (int i = 0; i < b.Length;)
        {
            int j = i;
            while (j < b.Length && b[j] == b[i])
            {
                j++;
            }
            parts.Add(Inv($"{b[i]:x2}x{j - i}"));
            i = j;
        }
        return string.Join(',', parts);
    }

    /// <summary>The C# twin of fdhState.</summary>
    private sealed class FdhState(TmpfsState tf)
    {
        public string Run(string line)
        {
            string res = Run1(line);
            tf.Idle();
            return res;
        }

        private FileDescription File(string name) => tf.Vt._fds[name];

        private string Run1(string line)
        {
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            VtState? st = f[0] == "newtf" ? null : tf.Vt;
            if (st is null)
            {
                return tf.Run1(line);
            }
            IContext ctx = st.Ctx;
            switch (f[0])
            {
                case "dtreg":
                    st.VfsObj.MustRegisterFilesystemType(DevtmpfsPkg.Name, new DevtmpfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                    return "ok";
                case "dtmount":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "devtmpfs", ref pop, DevtmpfsPkg.Name, new MountOptions(), out _));
                }
                case "fscnew":
                {
                    Errno err = FsconfigFd.New(ctx, st.VfsObj, f[2], Linux.O_RDWR, out FileDescription? fd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    st._fds[f[1]] = fd!;
                    return Inv($"ok flags={fd!.StatusFlags():x}");
                }
                case "fscset":
                {
                    var fsfd = (FsconfigFd)File(f[1]).Impl();
                    int colon = f[3].IndexOf(':');
                    string kind = colon < 0 ? f[3] : f[3][..colon];
                    string val = colon < 0 ? "" : f[3][(colon + 1)..];
                    IFSValue v = kind switch
                    {
                        "flag" => new FSValueFlag(),
                        "s" => new FSValueString(val),
                        "p" => new FSValuePath(val),
                        "b" => new FSValueBlob(Convert.FromHexString(val)),
                        _ => throw new InvalidOperationException(f[3]),
                    };
                    return Err(fsfd.SetParam(f[2], new FSParameter(v, -100)));
                }
                case "fsccreate":
                    return Err(((FsconfigFd)File(f[1]).Impl()).DoCmdCreate(ctx, st.VfsObj));
                case "fscreconf":
                    return Err(((FsconfigFd)File(f[1]).Impl()).DoCmdReconfigure(ctx, st.VfsObj));
                case "fscpeek":
                {
                    Errno err = ((FsconfigFd)File(f[1]).Impl()).PeekFilesystem(out string name, out MountOptions opts);
                    return err != Errno.NOERRNO ? Err(err) : $"ok {name} ro={(opts.ReadOnly ? "true" : "false")}";
                }
                case "fscmount":
                {
                    var fsfd = (FsconfigFd)File(f[1]).Impl();
                    Errno err = fsfd.PeekFilesystem(out _, out MountOptions opts);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    err = fsfd.GetFilesystem(out VfsFilesystem? fs, out VfsDentry? root);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    MountNamespace ns = st.VfsObj.NewMountNamespaceFrom(ctx, st.Creds, fs!, root, opts, null, true);
                    err = MountFd.New(ctx, ns, Linux.O_RDONLY, out FileDescription? mfd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    st._fds[f[2]] = mfd!;
                    return Inv($"ok flags={mfd!.StatusFlags():x}");
                }
                case "mfdinfo":
                {
                    FileDescription mfd = File(f[1]);
                    _ = (MountFd)mfd.Impl();
                    Errno err = mfd.Stat(ctx, new StatOptions { Mask = Linux.STATX_TYPE | Linux.STATX_MODE }, out Statx stat);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    VirtualDentry vd = mfd.VirtualDentry();
                    bool isRoot = vd.Dentry == vd.Mount.Root();
                    return Inv($"ok mode={Convert.ToString(stat.Mode, 8)} root={(isRoot ? "true" : "false")} ro={(vd.Mount.ReadOnly() ? "true" : "false")}");
                }
                case "ebpf":
                {
                    int n = (int)VtState.Int(f[2]);
                    var insns = new EBPFInstruction[n];
                    for (int i = 0; i < n; i++)
                    {
                        insns[i] = new EBPFInstruction { Code = 0xb7, Registers = (byte)i, Immediate = i };
                    }
                    if (n > 0)
                    {
                        insns[n - 1] = new EBPFInstruction { Code = 0x95 };
                    }
                    Program prog = Gvx.Ebpf.Ebpf.NewUnverifiedProgram(insns).Validate(default, (ulong)VtState.Int(f[3]));
                    Errno err = ProgramFD.New(ctx, st.VfsObj, Linux.O_RDWR, prog, out FileDescription? fd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    st._fds[f[1]] = fd!;
                    Program p = ((ProgramFD)fd!.Impl()).Program();
                    err = fd.Stat(ctx, new StatOptions { Mask = Linux.STATX_TYPE | Linux.STATX_MODE }, out Statx stat);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    IOSequence seq = IOSequence.OfBytes(new byte[1]);
                    Errno perr = fd.PRead(ctx, seq, 0, default, out _);
                    return Inv($"ok flags={fd.StatusFlags():x} id={p.ID().Value} type={(ulong)p.ProgType()} mode={Convert.ToString(stat.Mode, 8)} pread={Err(perr)}");
                }
                case "collect":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    var oopts = new OpenOptions { Flags = Linux.O_RDONLY };
                    Errno err = st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref oopts, out FileDescription? fd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    Agent a = Agent.NewAgent(ctx, fd!, f[1]);
                    a.Stop();
                    return "ok " + Runs(a.Bytes());
                }
            }
            return tf.Run1(line);
        }
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var tf = new TmpfsState();
        var s = new FdhState(tf);
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("fdhelpers", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = s.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 60);
    }
}
