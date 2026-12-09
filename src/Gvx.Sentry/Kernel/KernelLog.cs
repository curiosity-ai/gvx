// Port of pkg/sentry/kernel/syslog_xplat.go (the kernel log ring) and
// pkg/sentry/kernel/syslog.go (the dmesg easter egg). Go keeps each kernel's
// ring in a weak map; the port keeps it in a ConditionalWeakTable. Checkpoint
// persistence of the ring is not ported.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Waiter;

namespace Gvx.Sentry.Kernel;

/// <summary>Severity levels, facilities, and sizes of the kernel log (Go syslog_xplat.go constants).</summary>
public static class KernelLogConsts
{
    public const int LogEmerg = 0;
    public const int LogAlert = 1;
    public const int LogCrit = 2;
    public const int LogErr = 3;
    public const int LogWarning = 4;
    public const int LogNotice = 5;
    public const int LogInfo = 6;
    public const int LogDebug = 7;

    public const int LogFacilityKern = 0;
    public const int LogFacilityUser = 1;

    /// <summary>Selects default_message_loglevel in Emit.</summary>
    public const int LogDefaultLevel = -1;

    /// <summary>Linux CONFIG_LOG_BUF_SHIFT=17 (128 KiB).</summary>
    public const long KernelLogDefaultBufLen = 1 << 17;

    /// <summary>Linux CONFIG_LOG_BUF_SHIFT=12 (4 KiB).</summary>
    public const long KernelLogMinBufLen = 1 << 12;

    /// <summary>Linux LOG_BUF_LEN_MAX.</summary>
    public const long KernelLogMaxBufLen = 1L << 31;

    /// <summary>Linux PRINTK_MESSAGE_MAX for /dev/kmsg reads.</summary>
    public const int KernelLogMessageMax = 2048;

    /// <summary>Linux PRINTKRB_RECORD_MAX for record text and /dev/kmsg writes.</summary>
    public const int KernelLogRecordMax = 1024;

    internal const int LogAvgRecordBits = 5;
    internal const int LogBlockOverhead = 8;
    internal const int DefaultConsoleLogLevel = 7;
    internal const int DefaultMessageLogLevel = 4;
    internal const int MinimumConsoleLogLevel = 1;
}

/// <summary>One entry in the kernel log ring (Go KernelLogRecord).</summary>
public readonly record struct KernelLogRecord(ulong Seq, long Time, byte Facility, byte Level, byte[] Text)
{
    /// <summary>(Facility &lt;&lt; 3) | Level.</summary>
    public int Priority() => (Facility << 3) | Level;

    internal int BlockSize() => (Text.Length + KernelLogConsts.LogBlockOverhead + 7) & ~7;

    /// <summary>
    /// Appends the record in /dev/kmsg read format ("prio,seq,usec,-;text\n"),
    /// escaping as \xNN and capping the length at KernelLogMessageMax.
    /// </summary>
    public void AppendKmsg(List<byte> dst)
    {
        int start = dst.Count;
        AppendAscii(dst, string.Create(CultureInfo.InvariantCulture, $"{Priority()},{Seq},{Time / 1000},-;"));
        const string hex = "0123456789abcdef";
        foreach (byte c in Text)
        {
            bool escaped = c < ' ' || c >= 127 || c == '\\';
            int width = escaped ? 4 : 1;
            // Reserve one byte for the trailing newline.
            if (dst.Count - start + width > KernelLogConsts.KernelLogMessageMax - 1)
            {
                break;
            }
            if (escaped)
            {
                dst.Add((byte)'\\');
                dst.Add((byte)'x');
                dst.Add((byte)hex[c >> 4]);
                dst.Add((byte)hex[c & 15]);
                continue;
            }
            dst.Add(c);
        }
        dst.Add((byte)'\n');
    }

    /// <summary>Appends the record in syslog(2) format ("&lt;prio&gt;[ sec.usec] text\n").</summary>
    public void AppendSyslog(List<byte> dst)
    {
        long sec = Time / 1_000_000_000;
        long usec = Time % 1_000_000_000 / 1000;
        AppendAscii(dst, string.Create(CultureInfo.InvariantCulture, $"<{Priority()}>[{sec,5}.{usec:D6}] "));
        dst.AddRange(Text);
        dst.Add((byte)'\n');
    }

    // Go: syslogLen, len(AppendSyslog(nil)).
    internal int SyslogLen()
    {
        static int Digits(long n)
        {
            int d = 1;
            for (; n >= 10; n /= 10)
            {
                d++;
            }
            return d;
        }
        return 1 + Digits(Priority()) + 2 + Math.Max(5, Digits(Time / 1_000_000_000)) + 1 + 6 + 2 + Text.Length + 1;
    }

    private static void AppendAscii(List<byte> dst, string s)
    {
        foreach (char c in s)
        {
            dst.Add((byte)c);
        }
    }
}

/// <summary>The kernel log ring of one Kernel (Go KernelLog). Safe for concurrent callers.</summary>
public sealed partial class KernelLog
{
    private const int NoSavedConsole = -1;

    private Func<long>? _now;
    private readonly long _bufLen;
    private readonly long _maxRecords;
    private int _devkmsg;
    private volatile bool _dmesgRestrict;
    private readonly Queue _queue = new();
    private readonly System.Threading.Lock _mu = new();

    // The fields below are protected by _mu.
    private readonly List<KernelLogRecord> _records = [];
    private int _first;
    private long _used;
    private ulong _nextSeq;
    private ulong _clearSeq;
    private ulong _syslogSeq;
    private int _syslogPartial;
    private readonly int[] _levels =
        [KernelLogConsts.DefaultConsoleLogLevel, KernelLogConsts.DefaultMessageLogLevel, KernelLogConsts.MinimumConsoleLogLevel, KernelLogConsts.DefaultConsoleLogLevel];
    private int _savedConsole = NoSavedConsole;

    /// <summary>
    /// Allocates an empty ring, rounding bufLen up to a power of two within
    /// [KernelLogMinBufLen, KernelLogMaxBufLen] (Go NewKernelLog). now
    /// returns nanoseconds since boot.
    /// </summary>
    public KernelLog(long bufLen, Func<long>? now)
    {
        long size = KernelLogConsts.KernelLogMinBufLen;
        while (size < bufLen && size < KernelLogConsts.KernelLogMaxBufLen)
        {
            size <<= 1;
        }
        _now = now;
        _bufLen = size;
        _maxRecords = size >> KernelLogConsts.LogAvgRecordBits;
    }

    internal void SetNow(Func<long> now)
    {
        lock (_mu)
        {
            _now = now;
        }
    }

    /// <summary>The ring capacity in bytes.</summary>
    public long BufLen() => _bufLen;

    /// <summary>
    /// Splits text on newlines (ignoring one trailing newline), truncates
    /// lines to KernelLogRecordMax bytes, and appends one record per line. A
    /// negative level selects default_message_loglevel.
    /// </summary>
    public void Emit(int facility, int level, ReadOnlySpan<byte> text)
    {
        if (text.Length > 0 && text[^1] == (byte)'\n')
        {
            text = text[..^1];
        }
        lock (_mu)
        {
            // Sample the clock under _mu so sequence order matches timestamp order.
            long now = _now?.Invoke() ?? 0;
            if (level < 0)
            {
                level = _levels[1];
            }
            while (true)
            {
                int i = text.IndexOf((byte)'\n');
                ReadOnlySpan<byte> line = i < 0 ? text : text[..i];
                AppendLocked(new KernelLogRecord(0, now, (byte)facility, (byte)(level & 7), line[..Math.Min(line.Length, KernelLogConsts.KernelLogRecordMax)].ToArray()));
                if (i < 0)
                {
                    break;
                }
                text = text[(i + 1)..];
            }
        }
        _queue.Notify(EventMask.ReadableEvents | EventMask.EventErr | EventMask.EventPri);
    }

    /// <summary>Appends text under LogFacilityKern.</summary>
    public void Printk(int level, string text) => Emit(KernelLogConsts.LogFacilityKern, level, Encoding.UTF8.GetBytes(text));

    private void AppendLocked(KernelLogRecord r)
    {
        r = r with { Seq = _nextSeq };
        _nextSeq++;
        while (_first < _records.Count && (_used + r.BlockSize() > _bufLen || _records.Count - _first >= _maxRecords))
        {
            _used -= _records[_first].BlockSize();
            _records[_first] = default;
            _first++;
        }
        if (_first > 64 && _first * 2 >= _records.Count)
        {
            _records.RemoveRange(0, _first);
            _first = 0;
        }
        GrowRecordsCap(_records.Count + 1);
        _records.Add(r);
        _used += r.BlockSize();
    }

    private ulong FirstSeqLocked() => _first == _records.Count ? _nextSeq : _records[_first].Seq;

    /// <summary>The oldest live sequence number, or NextSeq when empty.</summary>
    public ulong FirstSeq()
    {
        lock (_mu)
        {
            return FirstSeqLocked();
        }
    }

    /// <summary>The sequence number of the next record.</summary>
    public ulong NextSeq()
    {
        lock (_mu)
        {
            return _nextSeq;
        }
    }

    /// <summary>The sequence number after the last Clear.</summary>
    public ulong ClearSeq()
    {
        lock (_mu)
        {
            return _clearSeq;
        }
    }

    /// <summary>The first live record with a sequence number at least seq; false when seq &gt;= NextSeq.</summary>
    public bool Lookup(ulong seq, out KernelLogRecord rec)
    {
        lock (_mu)
        {
            return LookupLocked(seq, out rec);
        }
    }

    private bool LookupLocked(ulong seq, out KernelLogRecord rec)
    {
        if (_first == _records.Count || seq >= _nextSeq)
        {
            rec = default;
            return false;
        }
        ulong first = _records[_first].Seq;
        if (seq < first)
        {
            seq = first;
        }
        rec = _records[_first + (int)(seq - first)];
        return true;
    }

    /// <summary>Advances clearSeq for SYSLOG_ACTION_CLEAR without evicting records.</summary>
    public void Clear()
    {
        lock (_mu)
        {
            _clearSeq = _nextSeq;
        }
    }

    /// <summary>Implements IWaitable.EventRegister.</summary>
    public Errors.Errno EventRegister(Entry e)
    {
        _queue.EventRegister(e);
        return Errors.Errno.NOERRNO;
    }

    /// <summary>Implements IWaitable.EventUnregister.</summary>
    public void EventUnregister(Entry e) => _queue.EventUnregister(e);

    /// <summary>The kernel.printk_devkmsg setting, as an int (Go DevkmsgMode).</summary>
    public int DevkmsgMode() => Volatile.Read(ref _devkmsg);

    public void SetDevkmsgMode(int m) => Volatile.Write(ref _devkmsg, m);

    /// <summary>The kernel.dmesg_restrict setting.</summary>
    public bool DmesgRestrict() => _dmesgRestrict;

    public void SetDmesgRestrict(bool restrict) => _dmesgRestrict = restrict;

    /// <summary>console_loglevel, default_message_loglevel, minimum_console_loglevel, default_console_loglevel.</summary>
    public int[] Levels()
    {
        lock (_mu)
        {
            return (int[])_levels.Clone();
        }
    }

    public void SetLevels(ReadOnlySpan<int> levels)
    {
        lock (_mu)
        {
            levels[..4].CopyTo(_levels);
        }
    }

    /// <summary>
    /// SYSLOG_ACTION_CONSOLE_LEVEL for levels 1 to 8, clamping below
    /// minimum_console_loglevel and clearing any saved console level.
    /// </summary>
    public bool SetConsoleLevel(int level)
    {
        if (level < 1 || level > 8)
        {
            return false;
        }
        lock (_mu)
        {
            _levels[0] = Math.Max(level, _levels[2]);
            _savedConsole = NoSavedConsole;
        }
        return true;
    }

    /// <summary>SYSLOG_ACTION_CONSOLE_OFF.</summary>
    public void ConsoleOff()
    {
        lock (_mu)
        {
            if (_savedConsole == NoSavedConsole)
            {
                _savedConsole = _levels[0];
            }
            _levels[0] = _levels[2];
        }
    }

    /// <summary>SYSLOG_ACTION_CONSOLE_ON.</summary>
    public void ConsoleOn()
    {
        lock (_mu)
        {
            if (_savedConsole != NoSavedConsole)
            {
                _levels[0] = _savedConsole;
                _savedConsole = NoSavedConsole;
            }
        }
    }

    /// <summary>
    /// SYSLOG_ACTION_READ_ALL and SYSLOG_ACTION_READ_CLEAR: whole records since
    /// clearSeq that fit in size bytes, formatted outside the lock.
    /// </summary>
    public byte[] ReadAll(long size, bool clear)
    {
        var newestFirst = new List<KernelLogRecord>();
        long total = 0;
        lock (_mu)
        {
            ulong start = Math.Max(_clearSeq, FirstSeqLocked());
            for (ulong seq = _nextSeq; seq > start; seq--)
            {
                LookupLocked(seq - 1, out var rec);
                int n = rec.SyslogLen();
                if (total + n > size)
                {
                    break;
                }
                total += n;
                newestFirst.Add(rec);
            }
            if (clear)
            {
                _clearSeq = _nextSeq;
            }
        }
        var outp = new List<byte>((int)total);
        for (int i = newestFirst.Count - 1; i >= 0; i--)
        {
            newestFirst[i].AppendSyslog(outp);
        }
        return [.. outp];
    }

    private void SkipGoneLocked()
    {
        ulong first = FirstSeqLocked();
        if (_syslogSeq < first)
        {
            _syslogSeq = first;
            _syslogPartial = 0;
        }
    }

    /// <summary>
    /// SYSLOG_ACTION_READ: consumes up to size formatted bytes from syslogSeq;
    /// empty when no unread record exists.
    /// </summary>
    public byte[] Read(long size)
    {
        var segments = new List<(KernelLogRecord Rec, int Skip, int Take)>();
        long got = 0;
        lock (_mu)
        {
            while (size > got)
            {
                SkipGoneLocked();
                if (!LookupLocked(_syslogSeq, out var rec))
                {
                    break;
                }
                int n = rec.SyslogLen() - _syslogPartial;
                long room = size - got;
                if (n <= room)
                {
                    segments.Add((rec, _syslogPartial, n));
                    got += n;
                    _syslogSeq = rec.Seq + 1;
                    _syslogPartial = 0;
                    continue;
                }
                if (got == 0)
                {
                    segments.Add((rec, _syslogPartial, (int)room));
                    got = room;
                    _syslogPartial += (int)room;
                }
                break;
            }
        }
        var outp = new List<byte>((int)got);
        var one = new List<byte>();
        foreach (var (rec, skip, take) in segments)
        {
            one.Clear();
            rec.AppendSyslog(one);
            outp.AddRange(one.GetRange(skip, take));
        }
        return [.. outp];
    }

    /// <summary>SYSLOG_ACTION_SIZE_UNREAD.</summary>
    public long UnreadSize()
    {
        lock (_mu)
        {
            SkipGoneLocked();
            long total = 0;
            for (ulong seq = _syslogSeq; seq < _nextSeq; seq++)
            {
                LookupLocked(seq, out var rec);
                total += rec.SyslogLen();
            }
            return total - _syslogPartial;
        }
    }

    /// <summary>
    /// Whether creds hold CAP_SYSLOG or CAP_SYS_ADMIN in the root user
    /// namespace of k (Go CanReadKernelLog).
    /// </summary>
    public static bool CanReadKernelLog(Credentials creds, Kernel k)
    {
        var root = k.RootUserNamespace()!;
        return creds.HasCapabilityIn(new Capability(Linux.CAP_SYSLOG), root) || creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), root);
    }
}

/// <summary>The sentry-global dmesg easter egg (Go syslog).</summary>
public sealed partial class SyslogMessages
{
    private readonly System.Threading.Lock _mu = new();
    private byte[]? _msg;

    private static readonly string[] s_allMessages =
    [
        "Synthesizing system calls...",
        "Mounting deweydecimalfs...",
        "Moving files to filing cabinet...",
        "Digging up root...",
        "Constructing home...",
        "Segmenting fault lines...",
        "Creating bureaucratic processes...",
        "Searching for needles in stacks...",
        "Preparing for the zombie uprising...",
        "Feeding the init monster...",
        "Creating cloned children...",
        "Daemonizing children...",
        "Waiting for children...",
        "Gathering forks...",
        "Committing treasure map to memory...",
        "Reading process obituaries...",
        "Searching for socket adapter...",
        "Creating process schedule...",
        "Generating random numbers by fair dice roll...",
        "Rewriting operating system in Javascript...",
        "Reticulating splines...",
        "Consulting tar man page...",
        "Forking spaghetti code...",
        "Checking naughty and nice process list...",
        "Checking naughty and nice process list...", // Check it up to twice.
        "Granting licence to kill(2)...", // British spelling for British movie.
        "Letting the watchdogs out...",
        "Conjuring /dev/null black hole...",
        "Adversarially training Redcode AI...",
        "Singleplexing /dev/ptmx...",
        "Recruiting cron-ies...",
        "Verifying that no non-zero bytes made their way into /dev/zero...",
        "Accelerating teletypewriter to 9600 baud...",
        "DeFUSEing fork bombs...",
        "Deleting VFS and rebuilding it from scratch...",
        "Asking an AI agent to fix the bugs...",
        "Rewriting the kernel in Rust...",
        "Politicking the oom killer...",
    ];

    /// <summary>Returns a copy of the log, creating it on first use (Go syslog.Log).</summary>
    public byte[] Log()
    {
        lock (_mu)
        {
            if (_msg is null)
            {
                var all = new List<string>(s_allMessages);
                var sb = new StringBuilder();
                void Line(double time, string m) =>
                    sb.Append("<6>[").Append(time.ToString("F6", CultureInfo.InvariantCulture).PadLeft(11)).Append("] ").Append(m).Append('\n');
                Line(0.0, "Starting gVisor...");
                double time = 0.1;
                for (int i = 0; i < 10; i++)
                {
                    time += Random.Shared.NextDouble() / 2;
                    int j = Random.Shared.Next(all.Count);
                    string m = all[j];
                    // Delete the selected message.
                    all[j] = all[^1];
                    all.RemoveAt(all.Count - 1);
                    Line(time, m);
                }
                time += Random.Shared.NextDouble() / 2;
                Line(time, "Ready!");
                _msg = Encoding.ASCII.GetBytes(sb.ToString());
            }
            return (byte[])_msg.Clone();
        }
    }
}

public sealed partial class Kernel
{
    private sealed class KernelLogEntry
    {
        public readonly System.Threading.Lock Mu = new();
        public long BufLen;
        public KernelLog? Log;
    }

    private static readonly ConditionalWeakTable<Kernel, KernelLogEntry> s_kernelLogs = new();
    private static readonly ConditionalWeakTable<Kernel, SyslogMessages> s_syslogs = new();

    /// <summary>The dmesg easter egg of the kernel (Go Kernel.Syslog).</summary>
    public SyslogMessages Syslog() => s_syslogs.GetValue(this, _ => new SyslogMessages());

    /// <summary>
    /// Sets the ring capacity before the first KernelLog call; false once the
    /// ring exists (Go SetKernelLogBufLen).
    /// </summary>
    public bool SetKernelLogBufLen(long bufLen)
    {
        var entry = KernelLogEntryFor();
        lock (entry.Mu)
        {
            if (entry.Log is not null)
            {
                return false;
            }
            entry.BufLen = bufLen;
            return true;
        }
    }

    /// <summary>The configured ring capacity, or 0 before SetKernelLogBufLen or KernelLog (Go KernelLogBufLen).</summary>
    public long KernelLogBufLen()
    {
        if (!s_kernelLogs.TryGetValue(this, out var entry))
        {
            return 0;
        }
        lock (entry.Mu)
        {
            return entry.Log?.BufLen() ?? entry.BufLen;
        }
    }

    /// <summary>The ring if it was allocated, or null (Go LookupKernelLog).</summary>
    public KernelLog? LookupKernelLog()
    {
        if (!s_kernelLogs.TryGetValue(this, out var entry))
        {
            return null;
        }
        lock (entry.Mu)
        {
            return entry.Log;
        }
    }

    /// <summary>Binds l as the ring of the kernel after restore (Go AttachKernelLog).</summary>
    public void AttachKernelLog(KernelLog l)
    {
        var entry = KernelLogEntryFor();
        lock (entry.Mu)
        {
            entry.BufLen = l.BufLen();
            entry.Log = l;
        }
        l.SetNow(UptimeFunc(new WeakReference<Kernel>(this)));
    }

    /// <summary>The kernel log ring, allocated on first access (Go KernelLog).</summary>
    public KernelLog KernelLog()
    {
        var entry = KernelLogEntryFor();
        lock (entry.Mu)
        {
            if (entry.Log is null)
            {
                long bufLen = entry.BufLen == 0 ? KernelLogConsts.KernelLogDefaultBufLen : entry.BufLen;
                entry.Log = new KernelLog(bufLen, UptimeFunc(new WeakReference<Kernel>(this)));
            }
            return entry.Log;
        }
    }

    // The log entry of the kernel; creating it creates the extension state
    // (Go: kernelLogEntryFor).
    private KernelLogEntry KernelLogEntryFor()
    {
        if (s_kernelLogs.TryGetValue(this, out var entry))
        {
            return entry;
        }
        EnsureExtState();
        return s_kernelLogs.GetValue(this, _ => new KernelLogEntry());
    }

    // Go: kernelUptimeFunc. Binds only a weak reference to the kernel.
    private static Func<long> UptimeFunc(WeakReference<Kernel> key) =>
        () => key.TryGetTarget(out var k) ? k.Uptime() : 0;

    // Go: uptime. Nanoseconds since boot, or zero before the timekeeper has clocks.
    private long Uptime() =>
        TimekeeperField is { HasClocks: true } tk ? tk.MonotonicClock.Now().Nanoseconds() : 0;
}
