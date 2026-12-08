// Port of pkg/sentry/hostmm: hostmm.go, cgroup.go, and membarrier.go. Linux only.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using AbiLinux = Gvx.Abi.Linux;

namespace Gvx.Sentry.Hostmm;

/// <summary>A Go error from pkg/sentry/hostmm, with Go's message.</summary>
public sealed class HostmmException(string message) : IOException(message);

/// <summary>
/// The host membarrier(2) operations that the process may use (Go:
/// hostmm.HostMemBarrier). Obtain one from <see cref="Hostmm.Probe"/>.
/// </summary>
public readonly struct HostMemBarrier(bool global, bool privateExpedited)
{
    private readonly bool _global = global;
    private readonly bool _privateExpedited = privateExpedited;

    /// <summary>Reports whether GlobalMemoryBarrier is supported.</summary>
    public bool HaveGlobalMemoryBarrier() => _global;

    /// <summary>Reports whether ProcessMemoryBarrier is supported and registration succeeded.</summary>
    public bool HaveProcessMemoryBarrier() => _privateExpedited;

    /// <summary>membarrier(MEMBARRIER_CMD_GLOBAL). Throws if unsupported, as Go panics.</summary>
    public Errno GlobalMemoryBarrier()
    {
        if (!_global)
        {
            throw new InvalidOperationException("hostmm: GlobalMemoryBarrier called, but host does not support it");
        }
        return HostErrno.FromResult(Posix.Syscall6(Sysno.Membarrier, AbiLinux.MEMBARRIER_CMD_GLOBAL, 0, 0, 0, 0, 0));
    }

    /// <summary>membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED). Throws if not registered, as Go panics.</summary>
    public Errno ProcessMemoryBarrier()
    {
        if (!_privateExpedited)
        {
            throw new InvalidOperationException("hostmm: ProcessMemoryBarrier called unexpectedly");
        }
        return HostErrno.FromResult(Posix.RawSyscall6(Sysno.Membarrier, AbiLinux.MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, 0, 0, 0));
    }
}

/// <summary>Host memory management helpers (Go: package hostmm).</summary>
public static class Hostmm
{
    /// <summary>
    /// Returns the selected option of
    /// /sys/kernel/mm/transparent_hugepage/{enabled,shmem_enabled,defrag}.
    /// </summary>
    public static string ReadTransparentHugepageEnum(string filename)
    {
        string data = File.ReadAllText(Path.Combine("/sys/kernel/mm/transparent_hugepage/", filename), Encoding.Latin1);
        return GetTransparentHugepageEnum(data);
    }

    /// <summary>
    /// Returns the option in square brackets in the contents of a
    /// transparent_hugepage file. Throws <see cref="HostmmException"/> if none.
    /// </summary>
    public static string GetTransparentHugepageEnum(string data)
    {
        // Go: regexp `\[.*\]`. The first '[' that a ']' follows on the same
        // line starts the match, which runs to the last ']' on that line.
        int start = 0;
        while (true)
        {
            int open = data.IndexOf('[', start);
            if (open < 0)
            {
                break;
            }
            int eol = data.IndexOf('\n', open);
            int close = data.LastIndexOf(']', eol < 0 ? data.Length - 1 : eol - 1, (eol < 0 ? data.Length : eol) - open);
            if (close > open)
            {
                return data[(open + 1)..close];
            }
            start = open + 1;
        }
        throw new HostmmException($"failed to find selected option in {GoQuote(data)}");
    }

    /// <summary>
    /// Calls f whenever the process' memory cgroup reports pressure at level
    /// (cgroup v1 memory.pressure_level). Returns a function that stops the
    /// notifications; call it at most once.
    /// </summary>
    public static Action NotifyCurrentMemcgPressureCallback(Action f, string level)
    {
        string cgdir = CurrentCgroupDirectory("memory");
        string pressurePath = Path.Combine(cgdir, "memory.pressure_level");
        using var pressureFile = File.OpenHandle(pressurePath, FileMode.Open, FileAccess.Read);
        string eventControlPath = Path.Combine(cgdir, "cgroup.event_control");
        using var eventControlFile = File.OpenHandle(eventControlPath, FileMode.Open, FileAccess.Write);
        Errno err = Eventfd.Create(out Eventfd eventFD);
        if (err != Errno.NOERRNO)
        {
            throw new HostmmException(err.ToString());
        }
        // The whole string must reach the kernel in one write.
        string eventControlStr = $"{eventFD.FD} {pressureFile.DangerousGetHandle()} {level}";
        byte[] bytes = Encoding.UTF8.GetBytes(eventControlStr);
        long n = Posix.Write((int)eventControlFile.DangerousGetHandle(), bytes);
        if (n != bytes.Length)
        {
            eventFD.Close();
            string e = n < 0 ? HostErrno.FromResult(n).ToString() : "<nil>";
            throw new HostmmException(
                $"error writing {GoQuote(eventControlStr)} to {eventControlPath}: got ({Math.Max(n, 0)}, {e}), wanted ({bytes.Length}, nil)");
        }
        Log.Debugf($"Receiving memory pressure level notifications from {pressurePath} at level {GoQuote(level)}");
        // The stop function sets the most significant bit of the eventfd value;
        // 2**63 pressure events between two reads are not plausible.
        const ulong stopVal = 1UL << 63;
        var stopped = new ManualResetEventSlim(false);
        var t = new Thread(() =>
        {
            while (true)
            {
                Errno e = eventFD.Read(out ulong val);
                if (e != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"failed to read from memory pressure level eventfd: {e}");
                }
                if (val >= stopVal)
                {
                    eventFD.Close();
                    stopped.Set();
                    return;
                }
                f();
            }
        })
        { IsBackground = true, Name = "hostmm-memcg" };
        t.Start();
        return () =>
        {
            eventFD.Write(stopVal);
            stopped.Wait();
        };
    }

    /// <summary>
    /// Maps one page of the memory file PROT_EXEC and unmaps it at once, so
    /// IMA measures the file while it is still small. A failed map only logs.
    /// </summary>
    public static void IMAWorkAroundForMemFile(ulong fd)
    {
        ulong page = HostArch.PageSize;
        long m = Posix.Mmap(0, page, 0x4 /* PROT_EXEC */, 0x1 /* MAP_SHARED */, (int)fd, 0);
        if (m < 0)
        {
            Log.Warningf($"Failed to pre-map MemoryFile PROT_EXEC: {HostErrno.FromResult(m)}");
            return;
        }
        long r = Posix.Munmap((nint)m, page);
        if (r < 0)
        {
            throw new InvalidOperationException($"failed to unmap PROT_EXEC MemoryFile mapping: {HostErrno.FromResult(r)}");
        }
    }

    /// <summary>
    /// Determines host membarrier(2) support in the background and, if asked
    /// and supported, registers for MEMBARRIER_CMD_PRIVATE_EXPEDITED.
    /// </summary>
    public static Task<HostMemBarrier> Probe(bool probePrivateExpedited) =>
        Task.Factory.StartNew(() => ProbeNow(probePrivateExpedited), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    internal static HostMemBarrier ProbeNow(bool probePrivateExpedited)
    {
        long supported = Posix.RawSyscall6(Sysno.Membarrier, AbiLinux.MEMBARRIER_CMD_QUERY, 0, 0, 0, 0, 0);
        if (supported < 0)
        {
            Errno e = HostErrno.FromResult(supported);
            if (e != Errno.ENOSYS)
            {
                Log.Warningf($"membarrier(MEMBARRIER_CMD_QUERY) failed: {e}");
            }
            return default;
        }
        bool global = (supported & AbiLinux.MEMBARRIER_CMD_GLOBAL) != 0;
        bool priv = false;
        if (probePrivateExpedited)
        {
            // Registration waits for an RCU grace period (tens of ms), so it runs only on request.
            const long req = AbiLinux.MEMBARRIER_CMD_PRIVATE_EXPEDITED | AbiLinux.MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
            if ((supported & req) == req)
            {
                long r = Posix.RawSyscall6(Sysno.Membarrier, AbiLinux.MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, 0, 0, 0);
                if (r < 0)
                {
                    Log.Warningf($"PERF: membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED) failed: {HostErrno.FromResult(r)}");
                }
                else
                {
                    priv = true;
                }
            }
        }
        return new HostMemBarrier(global, priv);
    }

    /// <summary>The directory of the process' cgroup for controller ctrl (cgroup v1).</summary>
    internal static string CurrentCgroupDirectory(string ctrl)
    {
        string root = CgroupRootDirectory(ctrl, File.ReadAllText("/proc/self/mounts", Encoding.Latin1));
        string cg = CurrentCgroup(ctrl, File.ReadAllText("/proc/self/cgroup", Encoding.Latin1));
        // Go: path.Join, which cleans the result.
        return CleanJoin(root, cg);
    }

    /// <summary>The mount point of the cgroup v1 hierarchy with controller ctrl, from /proc/self/mounts text.</summary>
    internal static string CgroupRootDirectory(string ctrl, string mounts)
    {
        const string path = "/proc/self/mounts";
        foreach (string line in ScanLines(mounts))
        {
            // fmt.Sscan into six strings: whitespace (newlines included) separates fields.
            string[] f = line.Split([' ', '\t', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 6)
            {
                throw new HostmmException($"failed to parse {path}: unexpected EOF");
            }
            if (f[2] != "cgroup")
            {
                continue;
            }
            if (f[3].Split(',').Contains(ctrl))
            {
                return f[1];
            }
        }
        throw new HostmmException($"no cgroup hierarchy mounted for controller {ctrl}");
    }

    /// <summary>The cgroup path for controller ctrl, from /proc/self/cgroup text.</summary>
    internal static string CurrentCgroup(string ctrl, string cgroups)
    {
        const string path = "/proc/self/cgroup";
        foreach (string line in ScanLines(cgroups))
        {
            string[] fields = line.Split(':');
            if (fields.Length != 3)
            {
                throw new HostmmException($"failed to parse {path}: line {GoQuote(line)}: got {fields.Length} fields, wanted 3");
            }
            if (fields[1].Split(',').Contains(ctrl))
            {
                return fields[2];
            }
        }
        throw new HostmmException($"not a member of a cgroup hierarchy for controller {ctrl}");
    }

    // bufio.ScanLines: split on '\n', drop one trailing '\r', no final empty line.
    private static IEnumerable<string> ScanLines(string s)
    {
        int i = 0;
        while (i < s.Length)
        {
            int nl = s.IndexOf('\n', i);
            string line = nl < 0 ? s[i..] : s[i..nl];
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }
            yield return line;
            if (nl < 0)
            {
                yield break;
            }
            i = nl + 1;
        }
    }

    // path.Join for absolute or relative slash paths.
    private static string CleanJoin(string a, string b)
    {
        string joined = a.Length == 0 ? b : b.Length == 0 ? a : a + "/" + b;
        if (joined.Length == 0)
        {
            return "";
        }
        bool rooted = joined[0] == '/';
        var parts = new List<string>();
        foreach (string p in joined.Split('/'))
        {
            if (p.Length == 0 || p == ".")
            {
                continue;
            }
            if (p == "..")
            {
                if (parts.Count > 0 && parts[^1] != "..")
                {
                    parts.RemoveAt(parts.Count - 1);
                }
                else if (!rooted)
                {
                    parts.Add(p);
                }
                continue;
            }
            parts.Add(p);
        }
        string r = string.Join('/', parts);
        return rooted ? "/" + r : r.Length == 0 ? "." : r;
    }

    // Go's %q for the ASCII text these files hold.
    private static string GoQuote(string s)
    {
        var sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                case '\r': sb.Append("\\r"); break;
                default:
                    if (c < 0x20 || c == 0x7f)
                    {
                        sb.Append("\\x").Append(((int)c).ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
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
