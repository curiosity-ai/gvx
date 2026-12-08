// Port of pkg/sentry/fsimpl/user (user.go and path.go): executable path
// lookup and user and group resolution for the init process.
//
// Go returns fmt.Errorf errors; the port throws UserException with Go's
// message, and ExecutableResolveException for ExecutableResolveError. Go
// reads files with bufio.Scanner and ignores scanner errors, so a read
// error or a line longer than bufio.MaxScanTokenSize ends the scan; the
// port's LineScanner does the same.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;

namespace Gvx.Sentry.Fsimpl.User;

/// <summary>An error with Go's message (Go fmt.Errorf errors of package user).</summary>
public class UserException(string message) : Exception(message);

/// <summary>A failure to resolve the executable in ResolveExecutablePath (Go ExecutableResolveError).</summary>
public sealed class ExecutableResolveException(string message) : UserException(message);

/// <summary>Package-level functions of pkg/sentry/fsimpl/user.</summary>
public static class User
{
    private static readonly KUID DefaultUID = new(0);
    private static readonly KGID DefaultGID = new(0);

    // strconv.ErrRange and strconv.ErrSyntax messages.
    private const string ErrRange = "value out of range";
    private const string ErrSyntax = "invalid syntax";

    /// <summary>
    /// Resolves the executable name given the working directory and
    /// environment (Go ResolveExecutablePath). Throws
    /// ExecutableResolveException when the executable cannot be found.
    /// </summary>
    public static string ResolveExecutablePath(IContext ctx, CreateProcessArgs args)
    {
        string name = args.Filename;
        if (name.Length == 0)
        {
            if (args.Argv.Length == 0)
            {
                throw new UserException("no filename or command provided");
            }
            name = args.Argv[0];
        }

        // Absolute paths can be used directly.
        if (name.StartsWith('/'))
        {
            return name;
        }

        // Paths with '/' in them are joined to the working directory, or to
        // the root if it is not set.
        if (name.IndexOf('/', StringComparison.Ordinal) > 0)
        {
            string wd = args.WorkingDirectory;
            if (wd.Length == 0)
            {
                wd = "/";
            }
            if (!wd.StartsWith('/'))
            {
                throw new UserException($"working directory {GoText.Quote(wd)} must be absolute");
            }
            return GoPath.Join(wd, name);
        }

        // Otherwise, look up the name in the paths.
        string[]? paths = GetPath(args.Envv);
        Errno err = Resolve(ctx, args.Credentials, args.MountNamespace!, paths, name, out string f);
        if (err != Errno.NOERRNO)
        {
            throw new ExecutableResolveException($"error finding executable {GoText.Quote(name)} in PATH {FormatPaths(paths)}: {err.Message()}");
        }
        return f;
    }

    // Go's %v of a []string.
    private static string FormatPaths(string[]? paths) => "[" + string.Join(' ', paths ?? []) + "]";

    // Searches for an executable in the PATH directories, with glibc
    // execvpe()'s error handling (Go resolve).
    private static Errno Resolve(IContext ctx, Credentials creds, MountNamespace mns, string[]? paths, string name, out string result)
    {
        result = "";
        VirtualDentry root = mns.Root(ctx);
        try
        {
            bool gotEACCES = false;
            Errno lastErr = Errno.ENOENT;
            foreach (string p in paths ?? [])
            {
                if (!p.StartsWith('/'))
                {
                    // Relative paths aren't safe; no one should be using them.
                    Log.Warningf($"Skipping relative path {GoText.Quote(p)} in $PATH");
                    continue;
                }

                string binPath = GoPath.Join(p, name);
                var pop = new PathOperation
                {
                    Root = root,
                    Start = root,
                    Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(binPath)),
                    FollowFinalSymlink = true,
                };
                var opts = new OpenOptions { FileExec = true, Flags = Linux.O_RDONLY };
                Errno err = root.Mount.Filesystem().VirtualFilesystem().OpenAt(ctx, creds, ref pop, ref opts, out FileDescription? fd);
                if (err == Errno.NOERRNO)
                {
                    fd!.DecRef(ctx);
                    result = binPath;
                    return Errno.NOERRNO;
                }

                // Preserve the last error, matching glibc's errno semantics.
                lastErr = err;
                switch (err)
                {
                    case Errno.EACCES:
                        gotEACCES = true;
                        break;
                    case Errno.ENOENT:
                    case Errno.ESTALE:
                    case Errno.ENOTDIR:
                    case Errno.ENODEV:
                    case Errno.ETIMEDOUT:
                        // Skip to the next PATH entry.
                        break;
                    default:
                        return err;
                }
            }
            return gotEACCES ? Errno.EACCES : lastErr;
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    // Returns the PATH of the environment as a list (Go getPath).
    private static string[]? GetPath(string[] env)
    {
        const string prefix = "PATH=";
        foreach (string e in env)
        {
            if (e.StartsWith(prefix, StringComparison.Ordinal))
            {
                return e[prefix.Length..].Split(':');
            }
        }
        return null;
    }

    // Go getExecUserHome.
    private static string GetExecUserHome(IContext ctx, MountNamespace mns, KUID uid)
    {
        const string defaultHome = "/";

        VirtualDentry root = mns.Root(ctx);
        try
        {
            Credentials creds = Auth.CredentialsFromContext(ctx);
            VirtualFilesystem vfsObj = root.Mount.Filesystem().VirtualFilesystem();
            var target = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Fspath.Path.Parse("/etc/passwd"u8),
            };
            Errno err = vfsObj.StatAt(ctx, creds, ref target, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
            if (err != Errno.NOERRNO)
            {
                return defaultHome;
            }
            if ((stat.Mask & Linux.STATX_TYPE) == 0 || (stat.Mode & Linux.FileTypeMask) != Linux.ModeRegular)
            {
                return defaultHome;
            }

            var opts = new OpenOptions { Flags = Linux.O_RDONLY };
            target = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Fspath.Path.Parse("/etc/passwd"u8),
            };
            err = vfsObj.OpenAt(ctx, creds, ref target, ref opts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return defaultHome;
            }
            try
            {
                return FindHomeInPasswd(uid.Value, new FileReader(ctx, fd!), defaultHome);
            }
            finally
            {
                fd!.DecRef(ctx);
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    /// <summary>
    /// Returns envv with HOME set from /etc/passwd if it is not already set
    /// (Go MaybeAddExecUserHome); otherwise envv itself.
    /// </summary>
    public static string[] MaybeAddExecUserHome(IContext ctx, MountNamespace vmns, KUID uid, string[] envv)
    {
        // Check if envv already contains HOME.
        foreach (string env in envv)
        {
            if (env.StartsWith("HOME=", StringComparison.Ordinal))
            {
                return envv;
            }
        }
        // Set HOME, as POSIX requires, from the user's /etc/passwd entry.
        string homeDir = GetExecUserHome(ctx, vmns, uid);
        return [.. envv, "HOME=" + homeDir];
    }

    /// <summary>
    /// Returns the home directory of uid in a passwd file, as runc does (Go
    /// findHomeInPasswd).
    /// </summary>
    internal static string FindHomeInPasswd(uint uid, Stream passwd, string defaultHome)
    {
        var s = new LineScanner(passwd);
        while (s.Scan(out string text))
        {
            string line = GoTrimSpace(text);
            if (line.Length == 0)
            {
                continue;
            }
            // Loosely parse the seven colon-separated fields of the entry,
            // as runc does for poorly written files.
            string[] parts = line.Split(':');
            bool found = false;
            string homeDir = "";
            for (int i = 0; i < parts.Length; i++)
            {
                switch (i)
                {
                    case 2:
                        if (GoText.TryParseUint(parts[i], 10, 32, out ulong parsedUID, out _) && parsedUID == uid)
                        {
                            found = true;
                        }
                        break;
                    case 5:
                        homeDir = parts[i];
                        break;
                }
            }
            if (found)
            {
                // A present uid without a home directory gives an empty
                // string, as runc does.
                return homeDir;
            }
        }
        return defaultHome;
    }

    private static FileDescription? OpenFile(IContext ctx, MountNamespace mns, string path)
    {
        Log.Infof($"Opening {GoText.Quote(path)}");
        VirtualDentry root = mns.Root(ctx);
        try
        {
            Credentials creds = Auth.CredentialsFromContext(ctx);
            var target = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)),
            };
            var opts = new OpenOptions { Flags = Linux.O_RDONLY };
            Errno err = root.Mount.Filesystem().VirtualFilesystem().OpenAt(ctx, creds, ref target, ref opts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"Failed to open {GoText.Quote(path)}, error: {err.Message()}");
                return null;
            }
            return fd;
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    // Distinguishes signed decimal IDs from user and group names (Go isNumericID).
    private static bool IsNumericID(string id)
    {
        if (id.Length > 0 && (id[0] == '+' || id[0] == '-'))
        {
            id = id[1..];
        }
        if (id.Length == 0)
        {
            return false;
        }
        foreach (char c in id)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }
        return true;
    }

    // Go parseID: the error text, or null.
    private static string? ParseID(string id, out uint v)
    {
        v = 0;
        if (!GoText.TryParseUint(id, 10, 32, out ulong n, out string? err))
        {
            return err;
        }
        if (n == Auth.NoID)
        {
            return $"ID {GoText.Quote(id)} is reserved: {ErrRange}";
        }
        v = (uint)n;
        return null;
    }

    private static string TrimPlus(string s) => s.StartsWith('+') ? s[1..] : s;

    /// <summary>
    /// Returns the gid of a group in a group file, or the number itself if
    /// gidString is numeric (Go FindGroupInGroupFile). A missing group gives
    /// 0; invalid numeric IDs throw.
    /// </summary>
    public static KGID FindGroupInGroupFile(Stream group, string gidString)
    {
        // A numeric gid needs no file.
        if (IsNumericID(gidString))
        {
            string? err = ParseID(TrimPlus(gidString), out uint gid);
            if (err is not null)
            {
                throw new UserException($"invalid group {GoText.Quote(gidString)}: {err}");
            }
            return new KGID(gid);
        }

        // group_name:password:gid:<user1,user2,user3>
        const int grpIdx = 0;
        const int gidIdx = 2;

        var s = new LineScanner(group);
        while (s.Scan(out string text))
        {
            string line = GoTrimSpace(text);
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            string[] parts = line.Split(':');
            if (parts[grpIdx] == gidString)
            {
                if (parts.Length <= gidIdx)
                {
                    throw new UserException($"missing GID for group {GoText.Quote(gidString)}: {ErrSyntax}");
                }
                string? err = ParseID(TrimPlus(parts[gidIdx]), out uint gid);
                if (err is not null)
                {
                    throw new UserException($"invalid GID for group {GoText.Quote(gidString)}: {err}");
                }
                return new KGID(gid);
            }
        }
        // Not found.
        return DefaultGID;
    }

    /// <summary>
    /// Returns a user's uid and gid from a passwd file (Go
    /// FindUIDGIDInPasswd). Invalid numeric requests or selected records throw.
    /// </summary>
    public static (KUID Uid, KGID Gid) FindUIDGIDInPasswd(Stream passwd, string user)
    {
        (KUID fallbackUID, KGID fallbackGID) = GetDefaultUIDGID(user);

        // The seven colon-separated fields of a passwd entry (man 5 passwd).
        const int numFields = 7;
        const int userIdx = 0;
        const int passwdIdx = 1;
        const int uidIdx = 2;
        const int gidIdx = 3;
        const int gecosIdx = 4;
        const int shellIdx = 6;
        string uStringOrID = SplitN2(user)[0];

        // Match the uid or the user name.
        int idxToMatch = IsNumericID(uStringOrID) ? uidIdx : userIdx;

        var s = new LineScanner(passwd);
        while (s.Scan(out string text))
        {
            string line = GoTrimSpace(text);
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split(':');
            bool matched = parts.Length > idxToMatch && parts[idxToMatch] == uStringOrID;
            if (parts.Length != numFields)
            {
                if (matched)
                {
                    throw new UserException($"invalid passwd record for user {GoText.Quote(uStringOrID)}: {ErrSyntax}");
                }
                // An invalid format gives the default values.
                return (fallbackUID, fallbackGID);
            }
            for (int i = 0; i < numFields; i++)
            {
                // The password, GECOS, and shell fields are optional.
                if (i is passwdIdx or shellIdx or gecosIdx)
                {
                    continue;
                }
                if (parts[i].Length == 0)
                {
                    if (matched)
                    {
                        throw new UserException($"empty field {i} for user {GoText.Quote(uStringOrID)}: {ErrSyntax}");
                    }
                    return (fallbackUID, fallbackGID);
                }
            }

            if (matched)
            {
                string? err = ParseID(parts[uidIdx], out uint uid);
                if (err is not null)
                {
                    throw new UserException($"invalid UID for user {GoText.Quote(uStringOrID)}: {err}");
                }
                err = ParseID(parts[gidIdx], out uint gid);
                if (err is not null)
                {
                    throw new UserException($"invalid GID for user {GoText.Quote(uStringOrID)}: {err}");
                }
                return (new KUID(uid), new KGID(gid));
            }
        }
        return (fallbackUID, fallbackGID);
    }

    // Go strings.SplitN(user, ":", 2).
    private static string[] SplitN2(string s) => s.Split(':', 2);

    // Go getDefaultUIDGID.
    private static (KUID, KGID) GetDefaultUIDGID(string user)
    {
        string[] usergroup = SplitN2(user);
        KUID uid = DefaultUID;
        KGID gid = DefaultGID;

        // A numeric user gives the uid; a name keeps 0.
        if (IsNumericID(usergroup[0]))
        {
            string? err = ParseID(TrimPlus(usergroup[0]), out uint u);
            if (err is not null)
            {
                throw new UserException($"invalid user {GoText.Quote(usergroup[0])}: {err}");
            }
            uid = new KUID(u);
        }

        // A numeric group gives the gid; a name keeps 0.
        if (usergroup.Length == 2 && IsNumericID(usergroup[1]))
        {
            string? err = ParseID(TrimPlus(usergroup[1]), out uint g);
            if (err is not null)
            {
                throw new UserException($"invalid group {GoText.Quote(usergroup[1])}: {err}");
            }
            gid = new KGID(g);
        }
        return (uid, gid);
    }

    /// <summary>
    /// Returns the uid and gid of user from /etc/passwd and /etc/group (Go
    /// GetExecUIDGIDFromUser). Invalid numeric requests or selected records
    /// throw; missing names and files keep the default uid and gid.
    /// </summary>
    public static (KUID Uid, KGID Gid) GetExecUIDGIDFromUser(IContext ctx, MountNamespace mns, string user)
    {
        // Validate both requested IDs before a missing file selects a fallback.
        (KUID uid, KGID gid) = GetDefaultUIDGID(user);
        FileDescription? fd = OpenFile(ctx, mns, "/etc/passwd");
        if (fd is null)
        {
            return (uid, gid);
        }
        FileDescription? fdg = null;
        try
        {
            // Resolve the primary group before any explicit group override.
            (uid, gid) = FindUIDGIDInPasswd(new FileReader(ctx, fd), user);
            string[] usergroup = SplitN2(user);

            // Resolve a group string.
            if (usergroup.Length == 2)
            {
                fdg = OpenFile(ctx, mns, "/etc/group");
                if (fdg is null)
                {
                    return (uid, DefaultGID);
                }
                gid = FindGroupInGroupFile(new FileReader(ctx, fdg), usergroup[1]);
            }
            return (uid, gid);
        }
        finally
        {
            fdg?.DecRef(ctx);
            fd.DecRef(ctx);
        }
    }

    // Go strings.TrimSpace: trims Unicode white space from valid UTF-8.
    private static string GoTrimSpace(string s)
    {
        int start = 0;
        int end = s.Length;
        while (start < end && IsGoSpace(s[start]))
        {
            start++;
        }
        while (end > start && IsGoSpace(s[end - 1]))
        {
            end--;
        }
        return s[start..end];
    }

    // Go unicode.IsSpace.
    private static bool IsGoSpace(char c) => c switch
    {
        '\t' or '\n' or '\v' or '\f' or '\r' or ' ' or '\u0085' or ' ' => true,
        _ => c > 0xff && char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.SpaceSeparator or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator,
    };

    /// <summary>Reads a file description as a stream (Go fileReader).</summary>
    private sealed class FileReader(IContext ctx, FileDescription fd) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        // A read error that came with data, reported on the next call as
        // Go's bufio.Scanner sees it after the data.
        private Errno _pending;

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pending != Errno.NOERRNO)
            {
                throw new IOException(_pending.Message());
            }
            byte[] buf = offset == 0 && count == buffer.Length ? buffer : new byte[count];
            Errno err = fd.Read(ctx, IOSequence.OfBytes(buf), default, out long n);
            if (!ReferenceEquals(buf, buffer))
            {
                Array.Copy(buf, 0, buffer, offset, n);
            }
            if (err != Errno.NOERRNO && err != GoErr.EOF)
            {
                if (n == 0)
                {
                    throw new IOException(err.Message());
                }
                _pending = err;
            }
            return (int)n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

/// <summary>
/// Go bufio.Scanner with ScanLines over a stream. A read error, or a line
/// longer than bufio.MaxScanTokenSize, ends the scan, as Go's callers ignore
/// Scanner.Err.
/// </summary>
internal sealed class LineScanner(Stream r)
{
    // Go bufio.MaxScanTokenSize.
    private const int MaxScanTokenSize = 64 * 1024;

    private byte[] _buf = [];
    private int _start;
    private int _end;
    private bool _eof;
    private bool _done;

    /// <summary>Returns the next line without its newline and a trailing CR.</summary>
    public bool Scan(out string line)
    {
        line = "";
        while (!_done)
        {
            // Look for a line in the buffered data.
            if (_end > _start)
            {
                int i = Array.IndexOf(_buf, (byte)'\n', _start, _end - _start);
                if (i >= 0)
                {
                    line = Decode(_buf.AsSpan(_start, i - _start));
                    _start = i + 1;
                    return true;
                }
                if (_eof)
                {
                    // The final, non-terminated line.
                    line = Decode(_buf.AsSpan(_start, _end - _start));
                    _start = _end;
                    return true;
                }
            }
            if (_eof)
            {
                _done = true;
                return false;
            }
            // Make room: shift data to the front, or grow up to the limit.
            if (_start > 0 && (_end == _buf.Length || _start == _end))
            {
                Array.Copy(_buf, _start, _buf, 0, _end - _start);
                _end -= _start;
                _start = 0;
            }
            if (_end == _buf.Length)
            {
                if (_buf.Length >= MaxScanTokenSize)
                {
                    // bufio.ErrTooLong.
                    _done = true;
                    return false;
                }
                int newSize = _buf.Length == 0 ? 4096 : Math.Min(_buf.Length * 2, MaxScanTokenSize);
                Array.Resize(ref _buf, newSize);
            }
            int n;
            try
            {
                n = r.Read(_buf, _end, _buf.Length - _end);
            }
            catch (IOException)
            {
                // Tokens read so far are still returned, then the scan ends.
                _eof = true;
                continue;
            }
            if (n == 0)
            {
                _eof = true;
                continue;
            }
            _end += n;
        }
        return false;
    }

    // Drops a trailing CR, as ScanLines does, and decodes the bytes.
    private static string Decode(ReadOnlySpan<byte> b)
    {
        if (b.Length > 0 && b[^1] == '\r')
        {
            b = b[..^1];
        }
        return Encoding.UTF8.GetString(b);
    }
}
