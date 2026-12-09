// Replays tests/golden/ext4litevfs/scripts.txt, written by
// oracle/golden_ext4litevfs.go from the real pkg/sentry/fsimpl/ext4lite VFS
// code: E4VfsState adds the ext4lite commands to the tmpfs interpreter
// (TmpfsTestState.cs), which runs the vfs interpreter (VfsTestState.cs).

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;
using E4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;

namespace Gvx.Tests;

/// <summary>The ext4lite commands of the VFS scripts (twin of e4vState).</summary>
internal sealed class E4VfsState : IDisposable
{
    private readonly TmpfsState _tf = new();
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

[Collection(Ext4liteCollection.Name)]
public sealed class Ext4liteVfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        using var st = new E4VfsState();
        var mismatches = new List<string>();
        int n = 0;
        foreach (string line in Golden.Lines("ext4litevfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = st.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 400);
    }
}
