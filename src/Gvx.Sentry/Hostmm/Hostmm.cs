// Port of pkg/sentry/hostmm: hostmm.go, cgroup.go, and membarrier.go.
// These are Linux host interfaces; other hosts report errors or no support.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sentry.Hostmm;

/// <summary>The host's membarrier(2) support (Go: hostmm.HostMemBarrier).</summary>
public readonly record struct HostMemBarrier(bool Global, bool PrivateExpedited)
{
    public bool HaveGlobalMemoryBarrier() => Global;

    public bool HaveProcessMemoryBarrier() => PrivateExpedited;

    /// <summary>Runs MEMBARRIER_CMD_GLOBAL. Throws if the host lacks it.</summary>
    public Errno GlobalMemoryBarrier()
    {
        if (!Global)
        {
            throw new InvalidOperationException("hostmm: GlobalMemoryBarrier called, but host does not support it");
        }
        return Hostmm.Result(Posix.Membarrier(Linux.MEMBARRIER_CMD_GLOBAL, 0));
    }

    /// <summary>Runs MEMBARRIER_CMD_PRIVATE_EXPEDITED. Throws if probing did not register it.</summary>
    public Errno ProcessMemoryBarrier()
    {
        if (!PrivateExpedited)
        {
            throw new InvalidOperationException("hostmm: ProcessMemoryBarrier called unexpectedly");
        }
        return Hostmm.Result(Posix.Membarrier(Linux.MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0));
    }
}

/// <summary>Package-level functions of pkg/sentry/hostmm.</summary>
public static partial class Hostmm
{
    internal static Errno Result(long r) => r < 0 ? Gvx.Host.HostErrno.FromResult(r) : Errno.NOERRNO;

    [GeneratedRegex(@"\[.*\]", RegexOptions.CultureInvariant)]
    private static partial Regex SelectedOption();

    /// <summary>Reads /sys/kernel/mm/transparent_hugepage/filename and returns its selected option.</summary>
    public static string ReadTransparentHugepageEnum(string filename)
    {
        byte[] data = File.ReadAllBytes(Path.Combine("/sys/kernel/mm/transparent_hugepage/", filename));
        return GetTransparentHugepageEnum(Encoding.Latin1.GetString(data));
    }

    /// <summary>
    /// Returns the bracketed option of a transparent_hugepage enum file.
    /// data holds one char per byte (Latin-1). Throws FormatException with Go's text.
    /// </summary>
    public static string GetTransparentHugepageEnum(string data)
    {
        Match m = SelectedOption().Match(data);
        if (!m.Success)
        {
            throw new FormatException($"failed to find selected option in {Quote(data)}");
        }
        return m.Value[1..^1];
    }

    /// <summary>
    /// Calls f whenever the current memory cgroup reports pressure at level.
    /// Returns a function that stops notifications. Throws on setup failure.
    /// </summary>
    public static Action NotifyCurrentMemcgPressureCallback(Action f, string level)
    {
        string cgdir = CurrentCgroupDirectory("memory");
        string pressurePath = Path.Combine(cgdir, "memory.pressure_level");
        using FileStream pressureFile = File.OpenRead(pressurePath);
        string eventControlPath = Path.Combine(cgdir, "cgroup.event_control");
        using FileStream eventControlFile = new(eventControlPath, System.IO.FileMode.Open, FileAccess.Write);
        int eventFD = Posix.Eventfd(0, 0);
        if (eventFD < 0)
        {
            throw new IOException(Gvx.Host.HostErrno.FromResult(eventFD).Message());
        }
        string eventControlStr = $"{eventFD} {pressureFile.SafeFileHandle.DangerousGetHandle()} {level}";
        try
        {
            eventControlFile.Write(Encoding.UTF8.GetBytes(eventControlStr));
            eventControlFile.Flush();
        }
        catch (IOException e)
        {
            Posix.Close(eventFD);
            throw new IOException($"error writing {Quote(eventControlStr)} to {eventControlPath}: got (0, {e.Message}), wanted ({eventControlStr.Length}, nil)", e);
        }
        Log.Debugf($"Receiving memory pressure level notifications from {pressurePath} at level {Quote(level)}");
        const ulong stopVal = 1UL << 63;
        var stopped = new ManualResetEventSlim();
        var thread = new Thread(() =>
        {
            Span<byte> buf = stackalloc byte[8];
            while (true)
            {
                long n = Posix.Read(eventFD, buf);
                if (n != 8)
                {
                    throw new InvalidOperationException($"failed to read from memory pressure level eventfd: {Result(n).Message()}");
                }
                if (BitConverter.ToUInt64(buf) >= stopVal)
                {
                    Posix.Close(eventFD);
                    stopped.Set();
                    return;
                }
                f();
            }
        })
        { IsBackground = true, Name = "memcg-pressure" };
        thread.Start();
        return () =>
        {
            Posix.Write(eventFD, BitConverter.GetBytes(stopVal));
            stopped.Wait();
        };
    }

    /// <summary>Maps fd PROT_EXEC once so IMA measures the memory file at creation (Linux).</summary>
    public static void IMAWorkAroundForMemFile(long fd)
    {
        const int protExec = 4;
        const int mapShared = 1;
        long m = Posix.Mmap(0, HostArch.PageSize, protExec, mapShared, (int)fd, 0);
        if (m < 0 && m > -4096)
        {
            Log.Warningf($"Failed to pre-map MemoryFile PROT_EXEC: {Result(m).Message()}");
            return;
        }
        if (Posix.Munmap((nint)m, HostArch.PageSize) is var r && r < 0)
        {
            throw new InvalidOperationException($"failed to unmap PROT_EXEC MemoryFile mapping: {Result(r).Message()}");
        }
    }

    /// <summary>Probes membarrier(2) support on another thread (Go: Probe returns a channel).</summary>
    public static Task<HostMemBarrier> Probe(bool probePrivateExpedited) => Task.Run(() => ProbeNow(probePrivateExpedited));

    private static HostMemBarrier ProbeNow(bool probePrivateExpedited)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            return default;
        }
        long supported = Posix.Membarrier(Linux.MEMBARRIER_CMD_QUERY, 0);
        if (supported < 0)
        {
            Errno e = Result(supported);
            if (e != Errno.ENOSYS)
            {
                Log.Warningf($"membarrier(MEMBARRIER_CMD_QUERY) failed: {e.Message()}");
            }
            return default;
        }
        bool global = (supported & Linux.MEMBARRIER_CMD_GLOBAL) != 0;
        bool priv = false;
        const long req = Linux.MEMBARRIER_CMD_PRIVATE_EXPEDITED | Linux.MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
        if (probePrivateExpedited && (supported & req) == req)
        {
            long r = Posix.Membarrier(Linux.MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0);
            if (r < 0)
            {
                Log.Warningf($"PERF: membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED) failed: {Result(r).Message()}");
            }
            else
            {
                priv = true;
            }
        }
        return new HostMemBarrier(global, priv);
    }

    /// <summary>Returns the directory of the current cgroup for controller ctrl.</summary>
    internal static string CurrentCgroupDirectory(string ctrl) =>
        Path.Join(CgroupRootDirectory(ctrl, File.ReadAllLines("/proc/self/mounts")), CurrentCgroup(ctrl, File.ReadAllLines("/proc/self/cgroup")));

    /// <summary>Finds the cgroup v1 mount for ctrl in /proc/self/mounts lines (Go: cgroupRootDirectory).</summary>
    internal static string CgroupRootDirectory(string ctrl, IEnumerable<string> lines)
    {
        const string path = "/proc/self/mounts";
        foreach (string line in lines)
        {
            string[] f = line.Split([' ', '\t', '\n', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 6)
            {
                // fmt.Sscan reports EOF with no fields and unexpected EOF with some.
                throw new FormatException($"failed to parse {path}: {(f.Length == 0 ? "EOF" : "unexpected EOF")}");
            }
            if (f[2] != "cgroup")
            {
                continue;
            }
            foreach (string mntopt in f[3].Split(','))
            {
                if (mntopt == ctrl)
                {
                    return f[1];
                }
            }
        }
        throw new FormatException($"no cgroup hierarchy mounted for controller {ctrl}");
    }

    /// <summary>Finds the cgroup path for ctrl in /proc/self/cgroup lines (Go: currentCgroup).</summary>
    internal static string CurrentCgroup(string ctrl, IEnumerable<string> lines)
    {
        const string path = "/proc/self/cgroup";
        foreach (string line in lines)
        {
            string[] fields = line.Split(':');
            if (fields.Length != 3)
            {
                throw new FormatException($"failed to parse {path}: line {Quote(line)}: got {fields.Length} fields, wanted 3");
            }
            foreach (string controller in fields[1].Split(','))
            {
                if (controller == ctrl)
                {
                    return fields[2];
                }
            }
        }
        throw new FormatException($"not a member of a cgroup hierarchy for controller {ctrl}");
    }

    /// <summary>Go's %q for text whose chars are bytes or printable runes.</summary>
    internal static string Quote(string s)
    {
        var sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\a': sb.Append("\\a"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\v': sb.Append("\\v"); break;
                default:
                    if (c < 0x20 || c == 0x7f)
                    {
                        sb.Append("\\x").Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        return sb.Append('"').ToString();
    }
}
