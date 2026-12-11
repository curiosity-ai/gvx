// Port of runsc/cmd/alias/bwrap/bwrap.go and the argument parser of cli.go:
// the bubblewrap command line of runsc's bwrap personality, the sandbox
// options it prepares, and the launch through sandboxexec/sandbox (Do).

using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sandboxexec.Sandbox;
using LinuxCapabilities = Gvx.Specs.LinuxCapabilities;
using Gvx.Runsc.Subcommands;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SandboxPkg = Gvx.Sandboxexec.Sandbox.Sandbox;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd.Alias.Bwrap
{
    /// <summary>A capability operation (Go: CapOp).</summary>
    public sealed record CapOp(string Type, string Cap)
    {
        public const string Drop = "drop";
        public const string Add = "add";
    }

    /// <summary>A directory --dir makes on the host under a bind mount (Go: HostDir).</summary>
    public sealed class HostDir
    {
        /// <summary>The path inside the sandbox.</summary>
        public string Dest = "";

        /// <summary>The path on the host.</summary>
        public string Path = "";

        /// <summary>Whether the enclosing bind mount is read-only.</summary>
        public bool ReadOnly;

        /// <summary>The mode of the directory.</summary>
        public uint Perms;

        // Go: HostDir.parentPerms. Parents are no more open than the leaf.
        private uint ParentPerms()
        {
            uint perms = 0x1ED /* 0755 */;
            if ((Perms & 0x38 /* 0070 */) == 0)
            {
                perms &= ~0x28u /* 0050 */;
            }
            if ((Perms & 0x7 /* 0007 */) == 0)
            {
                perms &= ~0x5u /* 0005 */;
            }
            return perms;
        }

        /// <summary>Makes the directory and its missing parents (Go: HostDir.make). Returns the errno.</summary>
        internal Errno Make(int uid, int gid)
        {
            if (GoOs.TryStat(Path, out GoFileInfo info) == Errno.NOERRNO)
            {
                return info.IsDir ? Errno.NOERRNO : Errno.ENOTDIR;
            }
            if (ReadOnly)
            {
                return Errno.EROFS;
            }
            var parents = new List<string>();
            for (string p = GoPath.Dir(Path); p != "/"; p = GoPath.Dir(p))
            {
                if (GoOs.TryStat(p, out _) == Errno.NOERRNO)
                {
                    break;
                }
                parents.Add(p);
            }
            for (int i = parents.Count - 1; i >= 0; i--)
            {
                if (Mkdir(parents[i], ParentPerms(), uid, gid) is var e && e != Errno.NOERRNO)
                {
                    return e;
                }
            }
            return Mkdir(Path, Perms, uid, gid);
        }

        // Go: mkdir. Keeps an inherited set-group-ID bit.
        private static Errno Mkdir(string path, uint perms, int uid, int gid)
        {
            byte[] p = GoOs.CString(path);
            int r = Posix.MkdirPath(p, perms);
            if (r < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                return e == Errno.EEXIST ? Errno.NOERRNO : e;
            }
            r = Posix.Fchownat(-100 /* AT_FDCWD */, p, uid, gid, 0);
            if (r < 0)
            {
                return Gvx.Host.HostErrno.FromResult(r);
            }
            if (GoOs.TryStat(path, out GoFileInfo fi) is var se && se != Errno.NOERRNO)
            {
                return se;
            }
            r = Posix.ChmodPath(p, perms | (fi.Mode & 0x400 /* S_ISGID */));
            return r < 0 ? Gvx.Host.HostErrno.FromResult(r) : Errno.NOERRNO;
        }
    }

    /// <summary>Thrown for a bwrap command line or configuration error.</summary>
    public sealed class BwrapException(string message) : RunscException(message);

    /// <summary>The parsed bwrap command line (Go: bwrapConfig).</summary>
    public sealed class BwrapConfig
    {
        private const string FlagPerms = "perms";
        private const uint MaxPerms = 0xFFF; // 07777
        private const uint DefaultDirPerms = 0x1ED; // 0755

        public List<Mount>? Mounts;
        public List<HostDir>? HostDirs;
        public List<CapOp>? CapOps;
        public bool UnshareNet;
        public List<string>? Args;
        public string Chdir = "";
        public List<string>? Env;
        public List<string>? UnsetEnv;
        public long UID = -1;
        public long GID = -1;
        public bool UnshareUser;
        public string Hostname = "";
        public string Argv0 = "";
        public bool AsPID1;
        public bool PrintVersion;

        internal Config? RunscConfig;
        private bool _hasArgv0;
        private uint? _nextPerms;

        // The process's working directory, for relative paths (Go: os.Getwd).
        private string _cwd = "";

        /// <summary>Whether --argv0 was given.</summary>
        internal bool HasArgv0 => _hasArgv0;

        /// <summary>The configuration as indented JSON (Go: String, json.MarshalIndent).</summary>
        public override string ToString()
        {
            var sb = new StringBuilder();
            void Str(string s) => GoText.AppendJsonString(sb, s);
            void Ind(int n) => sb.Append('\n').Append(' ', n * 2);
            void Strs(List<string>? l, int lvl)
            {
                if (l is null)
                {
                    sb.Append("null");
                    return;
                }
                if (l.Count == 0)
                {
                    sb.Append("[]");
                    return;
                }
                sb.Append('[');
                for (int i = 0; i < l.Count; i++)
                {
                    Ind(lvl + 1);
                    Str(l[i]);
                    if (i + 1 < l.Count)
                    {
                        sb.Append(',');
                    }
                }
                Ind(lvl);
                sb.Append(']');
            }
            void Objs<T>(List<T>? l, int lvl, Action<T, int> one)
            {
                if (l is null)
                {
                    sb.Append("null");
                    return;
                }
                if (l.Count == 0)
                {
                    sb.Append("[]");
                    return;
                }
                sb.Append('[');
                for (int i = 0; i < l.Count; i++)
                {
                    Ind(lvl + 1);
                    one(l[i], lvl + 1);
                    if (i + 1 < l.Count)
                    {
                        sb.Append(',');
                    }
                }
                Ind(lvl);
                sb.Append(']');
            }
            void Fields(int lvl, params (string Key, Action Value)[] fs)
            {
                sb.Append('{');
                for (int i = 0; i < fs.Length; i++)
                {
                    Ind(lvl + 1);
                    Str(fs[i].Key);
                    sb.Append(": ");
                    fs[i].Value();
                    if (i + 1 < fs.Length)
                    {
                        sb.Append(',');
                    }
                }
                Ind(lvl);
                sb.Append('}');
            }
            string B(bool b) => b ? "true" : "false";
            string N(long n) => n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Fields(0,
                ("Mounts", () => Objs(Mounts, 1, (m, l) => Fields(l,
                    ("Source", () => Str(m.Source)),
                    ("Destination", () => Str(m.Destination)),
                    ("Type", () => sb.Append(N((long)m.Type))),
                    ("ReadOnly", () => sb.Append(B(m.ReadOnly))),
                    ("Recursive", () => sb.Append(B(m.Recursive))),
                    ("Private", () => sb.Append(B(m.Private))),
                    ("NoSuid", () => sb.Append(B(m.NoSuid))),
                    ("NoDev", () => sb.Append(B(m.NoDev))),
                    ("Mode", () => sb.Append(m.Mode is { } md ? N(md) : "null"))))),
                ("HostDirs", () => Objs(HostDirs, 1, (d, l) => Fields(l,
                    ("Dest", () => Str(d.Dest)),
                    ("Path", () => Str(d.Path)),
                    ("ReadOnly", () => sb.Append(B(d.ReadOnly))),
                    ("Perms", () => sb.Append(N(d.Perms)))))),
                ("CapOps", () => Objs(CapOps, 1, (c, l) => Fields(l,
                    ("Type", () => Str(c.Type)),
                    ("Cap", () => Str(c.Cap))))),
                ("UnshareNet", () => sb.Append(B(UnshareNet))),
                ("Args", () => Strs(Args, 1)),
                ("Chdir", () => Str(Chdir)),
                ("Env", () => Strs(Env, 1)),
                ("UnsetEnv", () => Strs(UnsetEnv, 1)),
                ("UID", () => sb.Append(N(UID))),
                ("GID", () => sb.Append(N(GID))),
                ("UnshareUser", () => sb.Append(B(UnshareUser))),
                ("Hostname", () => Str(Hostname)),
                ("Argv0", () => Str(Argv0)),
                ("AsPID1", () => sb.Append(B(AsPID1))),
                ("PrintVersion", () => sb.Append(B(PrintVersion))));
            return sb.ToString();
        }

        /// <summary>The mounts every sandbox gets (Go: defaultMounts).</summary>
        internal static List<Mount> DefaultMounts() =>
        [
            new() { Destination = "/proc", Type = MountType.Proc },
            new() { Destination = "/sys", Type = MountType.Sysfs },
            new() { Destination = "/dev", Type = MountType.Devtmpfs },
            new() { Destination = "/dev/pts", Type = MountType.Devpts },
            new() { Destination = "/sys/fs/cgroup", Type = MountType.Cgroup },
            new() { Destination = "/tmp", Type = MountType.Tmpfs },
        ];

        private string Abs(string p) => p.StartsWith('/') ? GoPath.Clean(p) : GoPath.Join(_cwd, p);

        // Go: newMount.
        private Mount NewMount(string src, string dst, MountType type, bool readOnly)
        {
            if (dst.Length == 0)
            {
                throw new BwrapException("bwrap: destination path is empty");
            }
            dst = GoPath.Clean(dst);
            if (type != MountType.Bind)
            {
                return new Mount { Type = type, Destination = dst };
            }
            string absSrc = Abs(src);
            if (GoOs.TryStat(src.StartsWith('/') ? src : GoPath.Join(_cwd, src), out _) is var e && e != Errno.NOERRNO)
            {
                throw new BwrapException($"bwrap: Can't find source path {absSrc}: stat {src}: {e.HostMessage()}");
            }
            var m = new Mount { Type = MountType.Bind, Source = absSrc, Destination = dst, ReadOnly = readOnly };
            if (absSrc == "/")
            {
                m.Recursive = m.Private = m.NoSuid = m.NoDev = true;
            }
            return m;
        }

        private void AddMount(Mount m) => (Mounts ??= []).Add(m);

        private uint? TakePerms()
        {
            uint? p = _nextPerms;
            _nextPerms = null;
            return p;
        }

        // Go: getRootMount.
        private Mount? RootMount() => Mounts?.FirstOrDefault(m => m.Destination == "/");

        // Go: subDirPath. child under parent, rebased on parent.
        private bool SubDirPath(string parent, string child, out string path)
        {
            path = "";
            if (parent.Length == 0 || child.Length == 0)
            {
                return false;
            }
            string[] parentParts = Abs(parent).Split('/', StringSplitOptions.RemoveEmptyEntries);
            string[] childParts = Abs(child).Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (childParts.Length < parentParts.Length)
            {
                return false;
            }
            for (int i = 0; i < parentParts.Length; i++)
            {
                if (parentParts[i] != childParts[i])
                {
                    return false;
                }
            }
            path = GoPath.Join(parent, GoPath.Join(childParts[parentParts.Length..]));
            return true;
        }

        /// <summary>The working directory inside the sandbox (Go: mapCWD).</summary>
        internal string MapCWD()
        {
            string cwd = Chdir.Length != 0 ? Chdir : _cwd;
            foreach (Mount m in Mounts ?? [])
            {
                if (m.Source.Length == 0)
                {
                    continue;
                }
                if (SubDirPath(m.Source, cwd, out string path))
                {
                    string rest = path.StartsWith(m.Source, StringComparison.Ordinal) ? path[m.Source.Length..] : path;
                    return GoPath.Join(m.Destination, rest);
                }
            }
            return "/";
        }

        // filepath.Rel for clean absolute paths: false when target is not under base.
        private static bool RelUnder(string basePath, string target, out string rel)
        {
            basePath = GoPath.Clean(basePath);
            target = GoPath.Clean(target);
            rel = "";
            if (basePath == target)
            {
                rel = ".";
                return true;
            }
            string prefix = basePath == "/" ? "/" : basePath + "/";
            if (!target.StartsWith(prefix, StringComparison.Ordinal))
            {
                return false;
            }
            rel = target[prefix.Length..];
            return true;
        }

        // Go: hostPath. The last mount over path decides.
        private bool HostPath(string path, out Mount? bind, out string host)
        {
            bind = null;
            host = "";
            path = GoPath.Clean(path);
            for (int i = (Mounts?.Count ?? 0) - 1; i >= 0; i--)
            {
                Mount m = Mounts![i];
                if (!RelUnder(m.Destination, path, out string rel))
                {
                    continue;
                }
                if (m.Type != MountType.Bind)
                {
                    return false;
                }
                bind = m;
                host = GoPath.Join(m.Source, rel);
                return true;
            }
            return false;
        }

        // Go: hasMountAtOrBelow.
        private bool HasMountAtOrBelow(string path)
        {
            path = GoPath.Clean(path);
            return path == "/" || (Mounts ?? []).Any(m => RelUnder(path, m.Destination, out _));
        }

        // Go: resolveEnv. Drops entries without "=" and applies --unsetenv.
        private void ResolveEnv()
        {
            List<string>? env = null;
            foreach (string e in Env ?? [])
            {
                if (e.Contains('='))
                {
                    (env ??= []).Add(e);
                }
            }
            foreach (string u in UnsetEnv ?? [])
            {
                int i = env?.FindIndex(v => v.StartsWith(u + "=", StringComparison.Ordinal)) ?? -1;
                if (i >= 0)
                {
                    env!.RemoveAt(i);
                }
            }
            Env = env;
        }

        private static bool AcceptsPerms(string flag) => flag is "tmpfs" or "dir" or FlagPerms;

        /// <summary>
        /// Parses a bwrap command line (Go: parseBwrapArgs). env and cwd are
        /// the process's environment and working directory.
        /// </summary>
        public static BwrapConfig Parse(IReadOnlyList<string> args, List<string> env, string cwd)
        {
            var c = new BwrapConfig { Env = env, _cwd = cwd };
            for (int i = 0; i < args.Count;)
            {
                string arg = args[i];
                if (arg == "--version")
                {
                    c.PrintVersion = true;
                    return c;
                }
                if (c._nextPerms is not null && (!arg.StartsWith("--", StringComparison.Ordinal) || !AcceptsPerms(arg[2..])))
                {
                    throw new BwrapException($"bwrap: --{FlagPerms} must be followed by an option that creates a file");
                }
                if (arg == "--")
                {
                    c.Args = [.. args.Skip(i + 1)];
                    break;
                }
                if (!arg.StartsWith("--", StringComparison.Ordinal))
                {
                    if (arg.StartsWith('-'))
                    {
                        throw new BwrapException($"bwrap: Unknown option: {arg}");
                    }
                    c.Args = [.. args.Skip(i)];
                    break;
                }
                i = c.ParseFlag(arg[2..], arg, args, i);
            }
            c.ResolveEnv();
            if (c.Args is not { Count: > 0 } || c.Args[0].Length == 0)
            {
                throw new BwrapException("bwrap: no command specified");
            }
            return c;
        }

        private int ParseFlag(string name, string arg, IReadOnlyList<string> a, int i)
        {
            void Need(int n, string text)
            {
                if (i + n >= a.Count)
                {
                    throw new BwrapException(text);
                }
            }
            switch (name)
            {
                case "bind":
                case "ro-bind":
                    Need(2, $"bwrap: --{name} takes 2 arguments");
                    AddMount(NewMount(a[i + 1], a[i + 2], MountType.Bind, name == "ro-bind"));
                    return i + 3;
                case "tmpfs":
                {
                    Need(1, "bwrap: --tmpfs takes 1 argument");
                    Mount m = NewMount("", a[i + 1], MountType.Tmpfs, false);
                    m.Mode = TakePerms();
                    AddMount(m);
                    return i + 2;
                }
                case "dir":
                {
                    Need(1, "bwrap: --dir takes 1 argument");
                    string dst = a[i + 1];
                    uint? perms = TakePerms();
                    if (HostPath(dst, out Mount? bind, out string hostPath))
                    {
                        (HostDirs ??= []).Add(new HostDir { Dest = dst, Path = hostPath, ReadOnly = bind!.ReadOnly, Perms = perms ?? DefaultDirPerms });
                        return i + 2;
                    }
                    if (HasMountAtOrBelow(dst))
                    {
                        return i + 2;
                    }
                    Mount m = NewMount("", dst, MountType.Tmpfs, false);
                    m.Mode = perms;
                    AddMount(m);
                    return i + 2;
                }
                case "unshare-net":
                    UnshareNet = true;
                    return i + 1;
                case "share-net":
                    throw new BwrapException("bwrap: --share-net is currently not supported by runsc");
                case "chdir":
                    Need(1, "--chdir takes 1 argument");
                    Chdir = a[i + 1];
                    return i + 2;
                case "setenv":
                    Need(2, "bwrap: --setenv takes 2 arguments");
                    (Env ??= []).Add(a[i + 1] + "=" + a[i + 2]);
                    return i + 3;
                case "clearenv":
                {
                    string pwd = MapCWD();
                    Env = pwd.Length != 0 ? ["PWD=" + pwd] : null;
                    UnsetEnv = null;
                    return i + 1;
                }
                case "unsetenv":
                    Need(1, "bwrap: --unsetenv takes 1 argument");
                    (UnsetEnv ??= []).Add(a[i + 1]);
                    return i + 2;
                case "uid":
                case "gid":
                {
                    Need(1, $"bwrap: --{name} takes 1 argument");
                    if (!GoText.TryParseUint(a[i + 1], 10, 32, out ulong v, out string? err))
                    {
                        throw new BwrapException($"bwrap: Invalid {name} {a[i + 1]}: {err}");
                    }
                    if (name == "uid")
                    {
                        UID = (long)v;
                    }
                    else
                    {
                        GID = (long)v;
                    }
                    return i + 2;
                }
                case "unshare-user":
                    UnshareUser = true;
                    return i + 1;
                case "userns":
                    throw new BwrapException("bwrap: --userns is currently not supported by runsc");
                case "hostname":
                    Need(1, "bwrap: --hostname takes 1 argument");
                    Hostname = a[i + 1];
                    return i + 2;
                case "unshare-ipc":
                case "unshare-pid":
                case "unshare-uts":
                case "unshare-cgroup":
                case "new-session":
                case "die-with-parent":
                    return i + 1;
                case "proc":
                {
                    Need(1, "--proc takes 1 argument");
                    string dst = GoPath.Clean(a[i + 1]);
                    if ((Mounts ?? []).Any(m => m.Type == MountType.Proc && m.Destination == dst))
                    {
                        return i + 2;
                    }
                    AddMount(NewMount("", dst, MountType.Proc, false));
                    return i + 2;
                }
                case "dev":
                {
                    Need(1, "bwrap: --dev takes 1 argument");
                    string dst = GoPath.Clean(a[i + 1]);
                    if (DefaultMounts().Concat(Mounts ?? []).Any(m => m.Type == MountType.Devtmpfs && m.Destination == dst))
                    {
                        return i + 2;
                    }
                    Mount dev = NewMount("", dst, MountType.Devtmpfs, false);
                    Mount pts = NewMount("", GoPath.Join(dst, "pts"), MountType.Devpts, false);
                    AddMount(dev);
                    AddMount(pts);
                    return i + 2;
                }
                case "unshare-all":
                    UnshareUser = true;
                    UnshareNet = true;
                    return i + 1;
                case "cap-drop":
                case "cap-add":
                    Need(1, $"--{name} takes 1 argument");
                    (CapOps ??= []).Add(new CapOp(name == "cap-add" ? CapOp.Add : CapOp.Drop, a[i + 1]));
                    return i + 2;
                case "argv0":
                    Need(1, "bwrap: --argv0 takes one argument");
                    if (a[i + 1].Length == 0)
                    {
                        throw new BwrapException("bwrap: --argv0 does not support an empty value");
                    }
                    if (_hasArgv0)
                    {
                        throw new BwrapException("bwrap: --argv0 used multiple times");
                    }
                    Argv0 = a[i + 1];
                    _hasArgv0 = true;
                    return i + 2;
                case FlagPerms:
                {
                    Need(1, $"bwrap: --{FlagPerms} takes 1 argument");
                    if (_nextPerms is not null)
                    {
                        throw new BwrapException($"bwrap: --{FlagPerms} given twice for the same action");
                    }
                    if (!GoText.TryParseUint(a[i + 1], 8, 32, out ulong perms, out _) || perms > MaxPerms)
                    {
                        throw new BwrapException($"bwrap: --{FlagPerms} takes an octal argument <= 07777");
                    }
                    _nextPerms = (uint)perms;
                    return i + 2;
                }
                case "as-pid-1":
                    AsPID1 = true;
                    return i + 1;
                default:
                    throw new BwrapException($"bwrap: Unknown option: {arg}");
            }
        }

        /// <summary>Go: normalizeCap. "ALL" or a known CAP_ name.</summary>
        internal static string NormalizeCap(string capName)
        {
            string normCap = capName.Trim().ToUpperInvariant();
            if (normCap != "ALL")
            {
                if (!normCap.StartsWith("CAP_", StringComparison.Ordinal))
                {
                    normCap = "CAP_" + normCap;
                }
                if (!SU.AllCapabilities().Bounding!.Contains(normCap))
                {
                    throw new BwrapException($"bwrap: unknown cap: {capName}");
                }
            }
            return normCap;
        }

        /// <summary>Go: addCapability.</summary>
        internal static void AddCapability(LinuxCapabilities caps, string capName)
        {
            if (capName == "ALL")
            {
                LinuxCapabilities all = SU.AllCapabilities();
                caps.Bounding = all.Bounding;
                caps.Effective = all.Effective;
                caps.Inheritable = all.Inheritable;
                caps.Permitted = all.Permitted;
                caps.Ambient = all.Ambient;
                return;
            }
            // Each set gets its own list, as Go's append gives each slice.
            static List<string> AddUnique(List<string>? set, string c) => set?.Contains(c) == true ? set : [.. set ?? [], c];
            caps.Bounding = AddUnique(caps.Bounding, capName);
            caps.Effective = AddUnique(caps.Effective, capName);
            caps.Inheritable = AddUnique(caps.Inheritable, capName);
            caps.Permitted = AddUnique(caps.Permitted, capName);
            caps.Ambient = AddUnique(caps.Ambient, capName);
        }

        /// <summary>Go: dropCapability.</summary>
        internal static void DropCapability(LinuxCapabilities caps, string capName)
        {
            if (capName == "ALL")
            {
                caps.Bounding = caps.Effective = caps.Inheritable = caps.Permitted = caps.Ambient = null;
                return;
            }
            SU.DropCapability(caps, capName);
        }

        // Go: getEnvID.
        private static uint GetEnvID(string key, uint fallback)
        {
            string? s = Environment.GetEnvironmentVariable(key);
            if (s is null)
            {
                return fallback;
            }
            if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(s), 10, 64, out long v, out string? err))
            {
                throw new BwrapException($"{key}={GoText.Quote(s)}: {err}");
            }
            if (v < 0 || v >= uint.MaxValue)
            {
                throw new BwrapException($"{key}={GoText.Quote(s)}: value out of range");
            }
            return (uint)v;
        }

        // Go: generateUID.
        private static string GenerateUID() => "runsc-bwrap-" + Random.Shared.Next(1000000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);

        // Go: userNamespace.
        private Option[] UserNamespace(uint sudoUID, uint sudoGID)
        {
            int hostUID = Posix.Getuid();
            long targetUID = UID != -1 ? UID : hostUID;
            int hostGID = Posix.Getgid();
            long targetGID = GID != -1 ? GID : hostGID;
            List<Gvx.Specs.LinuxIDMapping> uidMappings = [new() { ContainerID = (uint)targetUID, HostID = sudoUID, Size = 1 }];
            List<Gvx.Specs.LinuxIDMapping> gidMappings = [new() { ContainerID = (uint)targetGID, HostID = sudoGID, Size = 1 }];
            // As root, the gofer needs container 0:0 mapped to host 0:0 to
            // setuid(0) and setgid(0).
            if (hostUID == 0)
            {
                if (targetUID != 0)
                {
                    uidMappings.Add(new() { ContainerID = 0, HostID = 0, Size = 1 });
                }
                if (targetGID != 0)
                {
                    gidMappings.Add(new() { ContainerID = 0, HostID = 0, Size = 1 });
                }
            }
            return [SandboxPkg.WithUser((uint)targetUID, (uint)targetGID), SandboxPkg.WithIDMappings(uidMappings, gidMappings)];
        }

        /// <summary>
        /// Checks the configuration, builds the sandbox options, and makes the
        /// host directories of --dir (Go: prepareSandbox).
        /// </summary>
        internal List<Option> PrepareSandbox()
        {
            if (UID != -1 && !UnshareUser)
            {
                throw new BwrapException("bwrap: Specifying --uid requires --unshare-user");
            }
            if (GID != -1 && !UnshareUser)
            {
                throw new BwrapException("bwrap: Specifying --gid requires --unshare-user");
            }
            string cwd = MapCWD();
            NetworkMode network = UnshareNet ? NetworkMode.None : NetworkMode.Host;
            var opts = new List<Option>
            {
                SandboxPkg.WithID(GenerateUID()),
                SandboxPkg.WithWorkingDir(cwd),
                // A bubblewrap sandbox holds only what the command line asks for.
                SandboxPkg.WithoutLinuxSystemMounts(),
                SandboxPkg.WithoutHostBinaryMounts(),
                SandboxPkg.WithoutBaseEnv(),
                SandboxPkg.WithEnv([.. Env ?? []]),
                SandboxPkg.WithNetwork(network),
                SandboxPkg.WithStateDir(RunscConfig?.RootDir ?? ""),
            };
            if (RunscConfig?.Debug == true)
            {
                opts.Add(SandboxPkg.WithDebug(RunscConfig.DebugLog));
            }
            if (Hostname.Length != 0)
            {
                opts.Add(SandboxPkg.WithHostname(Hostname));
            }
            var mounts = new List<Mount>();
            if (Mounts?.FirstOrDefault(m => m.Destination == "/") is { } rootMount)
            {
                opts.Add(SandboxPkg.WithRootfs(rootMount.Source, rootMount.ReadOnly));
            }
            else
            {
                mounts.Add(new Mount { Destination = "/", Type = MountType.Tmpfs });
            }
            mounts.AddRange(DefaultMounts());
            mounts.AddRange(Mounts ?? []);
            opts.Add(SandboxPkg.WithMount([.. mounts]));

            var namespaces = new List<Gvx.Specs.LinuxNamespace>();
            // Leave ownership unchanged without a user namespace. Otherwise the
            // mapped user must own new host directories to enter them.
            int dirUID = -1, dirGID = -1;
            if (UnshareUser)
            {
                uint sudoUID = GetEnvID("SUDO_UID", (uint)Posix.Getuid());
                uint sudoGID = GetEnvID("SUDO_GID", (uint)Posix.Getgid());
                namespaces.Add(new Gvx.Specs.LinuxNamespace { Type = "user" });
                opts.AddRange(UserNamespace(sudoUID, sudoGID));
                (dirUID, dirGID) = ((int)sudoUID, (int)sudoGID);
            }
            opts.Add(SandboxPkg.WithNamespaces([.. namespaces]));

            LinuxCapabilities caps = SU.AllCapabilities();
            foreach (CapOp op in CapOps ?? [])
            {
                string normCap = NormalizeCap(op.Cap);
                if (op.Type == CapOp.Add)
                {
                    AddCapability(caps, normCap);
                }
                else
                {
                    DropCapability(caps, normCap);
                }
            }
            opts.Add(SandboxPkg.WithCapabilities(caps));

            foreach (HostDir d in HostDirs ?? [])
            {
                Errno e = d.Make(dirUID, dirGID);
                if (e != Errno.NOERRNO)
                {
                    throw new BwrapException($"bwrap: Can't mkdir {d.Dest}: {e.HostMessage()}");
                }
            }
            return opts;
        }

        /// <summary>
        /// Runs the command in a gVisor sandbox and returns its exit code
        /// (Go: do). Errors are printed; they return ExitFailure.
        /// </summary>
        internal ExitStatus Do(CancellationToken ctx, out int exitCode)
        {
            exitCode = 0;
            List<Option> opts;
            try
            {
                opts = PrepareSandbox();
            }
            catch (RunscException e)
            {
                return RunscUtil.Errorf(e.Message);
            }
            // Configure the sandbox to invoke the current runsc executable.
            Environment.SetEnvironmentVariable(SandboxPkg.RunscPathEnvVar, SU.ExePath);
            SandboxPkg sb;
            try
            {
                sb = SandboxPkg.New(ctx, [.. opts]);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                return RunscUtil.Errorf($"bwrap: {e.Message}");
            }
            try
            {
                var execOpts = new List<ExecOption>
                {
                    SandboxPkg.WithExecStdio(GoFile.Stdio(0), GoFile.Stdio(1), GoFile.Stdio(2)),
                    SandboxPkg.WithExecSignalRelay(),
                };
                if (AsPID1)
                {
                    execOpts.Add(SandboxPkg.WithExecNewPIDNamespace());
                }
                List<string> argv = Args!;
                if (_hasArgv0)
                {
                    // bwrap names the program with COMMAND and lets --argv0
                    // replace argv[0], so the program path goes separately.
                    execOpts.Add(SandboxPkg.WithExecPath(argv[0]));
                    argv = [Argv0, .. argv.Skip(1)];
                }
                ExecResult res;
                try
                {
                    res = sb.Exec(ctx, argv, [.. execOpts]);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    return RunscUtil.Errorf($"bwrap: {e.Message}");
                }
                exitCode = res.ExitCode;
                return ExitStatus.ExitSuccess;
            }
            finally
            {
                if (sb.Close(ctx) is { } err)
                {
                    Log.Warningf($"bwrap: failed to clean up sandbox: {err}");
                }
            }
        }
    }
}
