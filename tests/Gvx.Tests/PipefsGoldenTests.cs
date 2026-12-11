// Differential tests for pkg/sentry/fsimpl/pipefs (oracle/golden_pipefs.go).
// PfState mirrors pfState.run in the oracle and falls back to SfState.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Vfs;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/golden_pipefs.go (Go pfState).</summary>
internal sealed class PfState
{
    private SfState _sf = null!;
    private Mount? _mnt;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => VtState.Err(e);

    private static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    internal static string StatString(in Statx s) =>
        Inv($"mask={X(s.Mask)} blksize={s.Blksize} nlink={s.Nlink} uid={s.UID} gid={s.GID} mode={Convert.ToString(s.Mode, 8)} ino={s.Ino} size={s.Size} blocks={s.Blocks} a={s.Atime.ToNsecCapped()} c={s.Ctime.ToNsecCapped()} m={s.Mtime.ToNsecCapped()} dev={s.DevMajor}:{s.DevMinor}");

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newpf")
        {
            _sf = new SfState();
            _sf.Run("newsf");
            _mnt = null;
            return "ok";
        }
        VtState st = _sf.Vt;
        IContext ctx = st.Ctx;
        FileDescription Fd(string name) => st._fds[name];
        Errno err;
        switch (f[0])
        {
            case "pfclock":
                ((KtClock)ctx.Value(KtimeFns.CtxRealtimeClock)!).NowNs += VtState.Int(f[1]);
                return "ok";
            case "pipefs":
            {
                err = Pipefs.NewFilesystem(st.VfsObj, out VfsFilesystem? fs);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _mnt = st.VfsObj.NewDisconnectedMount(fs!, null, default);
                fs!.DecRef(ctx);
                return Inv($"ok mnt={_mnt.ID} name={fs.FilesystemType().Name()} opts=\"{fs.Impl().MountOptions()}\"");
            }
            case "pfput":
                _mnt!.DecRef(ctx);
                _mnt = null;
                return "ok";
            case "pfminor":
            {
                err = st.VfsObj.GetAnonBlockDevMinor(out uint m);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st.VfsObj.PutAnonBlockDevMinor(m);
                return Inv($"ok {m}");
            }
            case "pipe":
            {
                uint flags = f.Length > 3 ? VtState.ParseOpenFlags(f[3], out _) : 0;
                err = Pipefs.NewConnectedPipeFDs(ctx, _mnt!, flags, out FileDescription? r, out FileDescription? w);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = r!;
                st._fds[f[2]] = w!;
                return $"ok r={X(VtState.Amd64OpenFlags(r!.StatusFlags()))}/{B(r.IsReadable())}/{B(r.IsWritable())} w={X(VtState.Amd64OpenFlags(w!.StatusFlags()))}/{B(w.IsReadable())}/{B(w.IsWritable())} {st.VdString(r.VirtualDentry())}";
            }
            case "preopen":
            {
                uint flags = VtState.ParseOpenFlags(f[3], out _);
                VirtualDentry vd = Fd(f[2]).VirtualDentry();
                var pop = new PathOperation { Root = vd, Start = vd };
                var oopts = new OpenOptions { Flags = flags };
                err = st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref oopts, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = nfd!;
                return $"ok flags={X(VtState.Amd64OpenFlags(nfd!.StatusFlags()))} r={B(nfd.IsReadable())} w={B(nfd.IsWritable())} {st.VdString(nfd.VirtualDentry())}";
            }
            case "pstat":
            {
                err = Fd(f[1]).Stat(ctx, new StatOptions { Mask = Linux.STATX_ALL }, out Statx s);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(s);
            }
            case "pstatat":
            {
                VirtualDentry vd = Fd(f[1]).VirtualDentry();
                var pop = new PathOperation { Root = vd, Start = vd };
                err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx s);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                pop = new PathOperation { Root = vd, Start = vd };
                err = st.VfsObj.StatFSAt(ctx, st.Creds, ref pop, out Statfs sfs);
                return Inv($"{Err(err)} {StatString(s)} fstype={X(sfs.Type)} namelen={sfs.NameLength} bsize={sfs.BlockSize}");
            }
            case "psetstat":
            {
                var opts = new SetStatOptions();
                foreach (string t in f.AsSpan(2))
                {
                    int eq = t.IndexOf('=', StringComparison.Ordinal);
                    string k = t[..eq], v = t[(eq + 1)..];
                    switch (k)
                    {
                        case "uid":
                            opts.Stat.Mask |= Linux.STATX_UID;
                            opts.Stat.UID = (uint)VtState.Int(v);
                            break;
                        case "gid":
                            opts.Stat.Mask |= Linux.STATX_GID;
                            opts.Stat.GID = (uint)VtState.Int(v);
                            break;
                        case "mode":
                            opts.Stat.Mask |= Linux.STATX_MODE;
                            opts.Stat.Mode = (ushort)Convert.ToUInt32(v, 8);
                            break;
                        case "size":
                            opts.Stat.Mask |= Linux.STATX_SIZE;
                            opts.Stat.Size = (ulong)VtState.Int(v);
                            break;
                        case "atime":
                            opts.Stat.Mask |= Linux.STATX_ATIME;
                            opts.Stat.Atime = Linux.NsecToStatxTimestamp(VtState.Int(v));
                            break;
                    }
                }
                return Err(Fd(f[1]).SetStat(ctx, opts));
            }
            case "ppath":
            {
                VirtualDentry vd = Fd(f[1]).VirtualDentry();
                err = st.VfsObj.PathnameWithDeleted(ctx, st.Roots[st.Cur], vd, out ByteString p);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                err = st.VfsObj.PathnameForGetcwd(ctx, st.Roots[st.Cur], vd, out ByteString p2);
                return $"ok {p} getcwd={Err(err)} {p2}";
            }
            case "pmappedname":
                return "ok " + Fd(f[1]).MappedName(ctx);
        }
        return _sf.Run(line);
    }
}

/// <summary>Replays the pipefs golden scripts.</summary>
public class PipefsGoldenTests
{
    [Fact]
    public void PipefsMatchesGo()
    {
        var mismatches = new List<string>();
        PfState? pf = null;
        foreach (string line in Golden.Lines("pipefs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            if (cmd == "newpf")
            {
                pf = new PfState();
            }
            string got = pf!.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
    }
}
