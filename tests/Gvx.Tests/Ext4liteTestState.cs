// The ext4lite commands of the VFS script interpreter (twin of e4vState in
// oracle/golden_ext4litevfs.go) and the state of the ext4lite benchmarks
// (twins of oracle/bench_ext4lite_test.go).

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Microsoft.Win32.SafeHandles;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

/// <summary>The ext4lite commands of the VFS scripts (twin of e4vState).</summary>
internal sealed class E4VfsState : IDisposable
{
    private readonly TmpfsState _tf = new();

    public VtState Vt => _tf.Vt;
    private readonly string _dir;
    private VirtualFilesystem? _regVFS;
    private readonly Dictionary<string, Volume> _volumes = [];

    public E4VfsState()
    {
        _dir = Path.Combine(Path.GetTempPath(), "e4vgolden-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        _tf.Dispose();
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        VtState st;
        switch (f[0])
        {
            case "newtf":
                _volumes.Clear();
                return _tf.Run(line);
            case "e4mount":
            {
                st = _tf.Vt;
                if (_regVFS != st.VfsObj)
                {
                    st.VfsObj.MustRegisterFilesystemType(E4.Name, new FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                    _regVFS = st.VfsObj;
                }
                bool ro = f.AsSpan(3).Contains("ro");
                long maxBytes = 0;
                foreach (string t in f.AsSpan(3))
                {
                    if (t.StartsWith("size=", StringComparison.Ordinal))
                    {
                        maxBytes = long.Parse(t["size=".Length..], CultureInfo.InvariantCulture);
                    }
                }
                SafeFileHandle file;
                try
                {
                    file = File.OpenHandle(Path.Combine(_dir, f[2]), ro ? System.IO.FileMode.Open : System.IO.FileMode.OpenOrCreate, ro ? FileAccess.Read : FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                }
                catch (IOException)
                {
                    return "openfail";
                }
                Ext4Error? verr = Volume.Open(file, new VolumeOptions { ReadOnly = ro, MaxBytes = maxBytes }, out Volume? vol);
                if (verr is not null)
                {
                    Errno le = verr.FindLinux();
                    return "volume " + (le != 0 ? VtState.Err(le) : "error: " + verr.Message);
                }
                _volumes[f[1]] = vol!;
                var opts = new MountOptions { ReadOnly = ro };
                opts.GetFilesystemOptions.InternalData = new InternalFilesystemOptions { Volume = vol, UniqueID = f[2] };
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                Errno err = st.VfsObj.MountAt(st.Ctx, st.Creds, f[2], ref pop, E4.Name, opts, out _);
                if (err != Errno.NOERRNO)
                {
                    _ = vol!.Close();
                }
                return VtState.Err(err);
            }
            case "e4stat":
            {
                st = _tf.Vt;
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, f.AsSpan(2));
                Errno err = st.VfsObj.StatAt(st.Ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx s);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok ino={s.Ino} mode={Convert.ToString(s.Mode, 8)} nlink={s.Nlink} uid={s.UID} gid={s.GID} size={s.Size} blocks={s.Blocks} blksize={s.Blksize}");
            }
            case "e4statfs":
            {
                st = _tf.Vt;
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                Errno err = st.VfsObj.StatFSAt(st.Ctx, st.Creds, ref pop, out Statfs sf);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok type={sf.Type:x} bsize={sf.BlockSize} blocks={sf.Blocks} bfree={sf.BlocksFree} bavail={sf.BlocksAvailable} files={sf.Files} ffree={sf.FilesFree} namelen={sf.NameLength}");
            }
            case "e4fsync":
                st = _tf.Vt;
                if (!st._fds.TryGetValue(f[1], out FileDescription? fd))
                {
                    return "nofd";
                }
                return VtState.Err(fd.Sync(st.Ctx));
            case "e4alloc":
            {
                if (!_volumes.TryGetValue(f[1], out Volume? vol))
                {
                    return "novol";
                }
                var b = new StringBuilder("ok");
                foreach (BlockExtent e in vol.AllocatedBlocks())
                {
                    b.Append(CultureInfo.InvariantCulture, $" {e.Block}+{e.Count}");
                }
                return b.ToString();
            }
        }
        return _tf.Run(line);
    }
}

/// <summary>The state of the ext4lite benchmarks: a fresh volume with a 1 MiB file four directories deep.</summary>
internal sealed class Ext4liteBenchState : IDisposable
{
    internal static readonly string[] Setup =
    [
        "newtf 8589934592", "mkdir /m 0755", "e4mount /m bench.img",
        "mkdir /m/a 0755", "mkdir /m/a/b 0755", "mkdir /m/a/b/c 0755",
        "open f /m/a/b/c/data creat|rdwr 0644", "wbytes f 1048576 x", "e4fsync f",
    ];

    private readonly E4VfsState _s = new();
    private readonly FileDescription _fd;
    private readonly byte[] _lookupPath = "/m/a/b/c/data"u8.ToArray();

    public Ext4liteBenchState()
    {
        foreach (string line in Setup)
        {
            string res = _s.Run(line);
            if (!res.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{line}: {res}");
            }
        }
        _fd = _s.Vt.FdOf("f");
    }

    public void Dispose()
    {
        foreach (FileDescription fd in _s.Vt._fds.Values)
        {
            fd.DecRef(_s.Vt.Ctx);
        }
        _s.Vt._fds.Clear();
        _s.Run("umount /m");
        _s.Dispose();
    }

    /// <summary>Reads 4 KiB at offset 64 KiB of the file.</summary>
    public void Read4K(IOSequence dst)
    {
        Errno err = _fd.PRead(_s.Vt.Ctx, dst, 65536, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Overwrites 4 KiB at offset 64 KiB of the file.</summary>
    public void Write4K(IOSequence src)
    {
        Errno err = _fd.PWrite(_s.Vt.Ctx, src, 65536, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Gets the dentry of the file four directories deep.</summary>
    public void Lookup()
    {
        VtState vt = _s.Vt;
        PathOperation pop = vt.Pop(_lookupPath, true, default);
        Errno err = vt.VfsObj.GetDentryAt(vt.Ctx, vt.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        vd.DecRef(vt.Ctx);
    }

    private static void Throw(Errno err) => throw new InvalidOperationException(err.Message());
}
