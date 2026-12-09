// Go os and path/filepath behavior on the running host for pkg/gvx:
// filepath.IsAbs, Abs, Clean, Join, Dir, Base, Rel, and EvalSymlinks, os.Stat
// with its *PathError text, os.SameFile, and os.UserHomeDir.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Sdk;

/// <summary>An *os.PathError: "op path: text". NotExist reports os.ErrNotExist.</summary>
public sealed class GoPathException(string op, string path, Errno errno)
    : IOException(op + " " + path + ": " + errno.HostMessage())
{
    /// <summary>The Linux errno of the failure.</summary>
    public Errno Errno { get; } = errno;

    /// <summary>errors.Is(err, os.ErrNotExist).</summary>
    public bool NotExist => Errno == Errno.ENOENT;

    /// <summary>errors.Is(err, os.ErrPermission).</summary>
    public bool Permission => Errno is Errno.EACCES or Errno.EPERM;
}

/// <summary>The result of os.Stat on a host path.</summary>
internal readonly record struct HostStat(HostPathKind Kind, ulong Dev, ulong Ino, uint TypeMode, uint Perm = 0)
{
    /// <summary>fs.FileMode.String of the entry: type letters, then the permission bits.</summary>
    public string ModeString()
    {
        string t = TypeString();
        var sb = new System.Text.StringBuilder(t[..^9]);
        if ((Perm & 0x800) != 0)
        {
            sb.Append('u');
        }
        if ((Perm & 0x400) != 0)
        {
            sb.Append('g');
        }
        if ((Perm & 0x200) != 0)
        {
            sb.Append('t');
        }
        const string rwx = "rwxrwxrwx";
        for (int i = 0; i < 9; i++)
        {
            sb.Append((Perm & (1u << (8 - i))) != 0 ? rwx[i] : '-');
        }
        return sb.ToString();
    }

    public bool IsDir => Kind == HostPathKind.Dir;

    public bool IsRegular => Kind == HostPathKind.Regular;

    public bool SameFile(in HostStat o) => Dev == o.Dev && Ino == o.Ino;

    /// <summary>fs.FileMode.Type().String() of the entry (Go's os mode letters).</summary>
    public string TypeString()
    {
        uint t = TypeMode & 0xF000;
        string letters = t switch
        {
            0x4000 => "d",
            0xA000 => "L",
            0x6000 => "D",
            0x1000 => "p",
            0xC000 => "S",
            0x2000 => "Dc",
            _ => Kind switch
            {
                HostPathKind.Dir => "d",
                HostPathKind.Symlink => "L",
                HostPathKind.Other => "?",
                _ => "",
            },
        };
        return letters + "---------";
    }
}

/// <summary>Host path operations with Go's semantics on the running host OS.</summary>
internal static class HostFiles
{
    /// <summary>The host is Windows.</summary>
    public static readonly bool Windows = OperatingSystem.IsWindows();

    /// <summary>filepath.Separator.</summary>
    public static char Separator => Windows ? '\\' : '/';

    /// <summary>filepath.IsAbs.</summary>
    public static bool IsAbs(string p)
    {
        if (!Windows)
        {
            return p.StartsWith('/');
        }
        int l = GoPathWindows.VolumeNameLen(p);
        if (l == 0)
        {
            return false;
        }
        if (l > 2 && p.Length >= 2 && GoPathWindows.IsPathSeparator(p[0]) && GoPathWindows.IsPathSeparator(p[1]))
        {
            return true;
        }
        string rest = p[l..];
        return rest.Length > 0 && GoPathWindows.IsPathSeparator(rest[0]);
    }

    /// <summary>filepath.Clean.</summary>
    public static string Clean(string p) => Windows ? GoPathWindows.Clean(p) : GoPath.Clean(p);

    /// <summary>filepath.Join.</summary>
    public static string Join(params ReadOnlySpan<string> elems) => Windows ? GoPathWindows.Join(elems) : GoPath.Join(elems);

    /// <summary>filepath.Dir.</summary>
    public static string Dir(string p)
    {
        if (Windows)
        {
            return GoPathWindows.Dir(p);
        }
        int i = p.LastIndexOf('/');
        return GoPath.Clean(i < 0 ? "." : p[..(i + 1)]);
    }

    /// <summary>filepath.Base.</summary>
    public static string Base(string p)
    {
        if (p.Length == 0)
        {
            return ".";
        }
        while (p.Length > 0 && IsSep(p[^1]))
        {
            p = p[..^1];
        }
        if (Windows)
        {
            p = p[GoPathWindows.VolumeNameLen(p)..];
        }
        int i = p.Length - 1;
        while (i >= 0 && !IsSep(p[i]))
        {
            i--;
        }
        p = p[(i + 1)..];
        return p.Length == 0 ? Separator.ToString() : p;
    }

    /// <summary>filepath.Rel; null with err set when targ cannot be made relative to basePath.</summary>
    public static string? Rel(string basePath, string targ, out string? err) =>
        Windows ? GoPathWindows.Rel(basePath, targ, out err) : GoPath.Rel(basePath, targ, out err);

    /// <summary>os.IsPathSeparator.</summary>
    public static bool IsSep(char c) => c == '/' || (Windows && c == '\\');

    /// <summary>filepath.Abs. The working directory read cannot fail in .NET.</summary>
    public static string Abs(string p)
    {
        if (Windows)
        {
            return p.Length == 0 ? Clean(Directory.GetCurrentDirectory()) : Clean(Path.GetFullPath(p));
        }
        return IsAbs(p) ? GoPath.Clean(p) : GoPath.Join(Directory.GetCurrentDirectory(), p);
    }

    /// <summary>os.Stat (follow) or os.Lstat. Throws a GoPathException.</summary>
    public static HostStat Stat(string p, bool follow = true)
    {
        Errno e = TryStat(p, out HostStat st, follow);
        if (e != Errno.NOERRNO)
        {
            throw new GoPathException(follow ? "stat" : "lstat", p, e);
        }
        return st;
    }

    /// <summary>os.Stat without throwing: the Linux errno of the failure.</summary>
    public static Errno TryStat(string p, out HostStat st, bool follow = true)
    {
        st = default;
        if (p.Length == 0)
        {
            return Errno.ENOENT;
        }
        Errno e = HostPathStat.Stat(p, follow, out HostPathInfo info);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        uint typeMode = info.Kind switch
        {
            HostPathKind.Regular => 0x8000u,
            HostPathKind.Dir => 0x4000u,
            HostPathKind.Symlink => 0xA000u,
            _ => 0u,
        };
        if (info.Kind == HostPathKind.Other && !Windows)
        {
            byte[] c = System.Text.Encoding.UTF8.GetBytes(p + "\0");
            if (Posix.StatMode(c, !follow, out uint mode) >= 0)
            {
                typeMode = mode & 0xF000;
            }
        }
        st = new HostStat(info.Kind, info.Dev, info.Ino, typeMode, info.Perm & 0xFFF);
        return Errno.NOERRNO;
    }

    /// <summary>filepath.EvalSymlinks; false when a component cannot be resolved.</summary>
    public static bool EvalSymlinks(string p, out string resolved) => HostPathStat.EvalSymlinks(p, out resolved);

    /// <summary>os.UserHomeDir: the error text matches Go's.</summary>
    public static string? UserHomeDir(out string? err)
    {
        err = null;
        string env = Windows ? "USERPROFILE" : "HOME";
        string? v = Environment.GetEnvironmentVariable(env);
        if (string.IsNullOrEmpty(v))
        {
            err = "$" + env + " is not defined";
            if (Windows)
            {
                err = "%userprofile% is not defined";
            }
            return null;
        }
        return v;
    }

    /// <summary>The host operating system as Go's runtime.GOOS.</summary>
    public static string Goos =>
        Windows ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : OperatingSystem.IsAndroid() ? "android" : "linux";

    /// <summary>The host architecture as Go's runtime.GOARCH.</summary>
    public static string Goarch =>
        System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "arm64" : "amd64";
}
