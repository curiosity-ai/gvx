// Port of runsc/boot/procfs/dump.go.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Limits;

namespace Gvx.Runsc.Boot.Procfs;

/// <summary>An application file descriptor (Go <c>procfs.FDInfo</c>).</summary>
public record struct FDInfo(int Number, ByteString Path, ushort Mode);

/// <summary>The uid or gid lines of /proc/[pid]/status (Go <c>procfs.UIDGID</c>).</summary>
public record struct UIDGID(uint Real, uint Effective, uint Saved, uint Filesystem);

/// <summary>Fields of /proc/[pid]/status (Go <c>procfs.Status</c>).</summary>
public record struct Status(ByteString Comm, int PID, int PPID, UIDGID UID, UIDGID GID, ulong VMSize, ulong VMRSS);

/// <summary>Fields of /proc/[pid]/stat (Go <c>procfs.Stat</c>).</summary>
public record struct Stat(int PGID, int SID);

/// <summary>One line of /proc/[pid]/maps (Go <c>procfs.Mapping</c>).</summary>
public record struct Mapping(
    AddrRange Address,
    AccessType Permissions,
    ByteString Private,
    ulong Offset,
    uint DevMajor,
    uint DevMinor,
    ulong Inode,
    ByteString Pathname);

/// <summary>One line of /proc/[pid]/cgroup (Go <c>procfs.CgroupEntry</c>).</summary>
public record struct CgroupEntry(uint HierarchyID, ByteString Controllers, ByteString Path);

/// <summary>The procfs dump of one process (Go <c>procfs.ProcessProcfsDump</c>). See proc(5).</summary>
public sealed partial class ProcessProcfsDump
{
    /// <summary>The target of /proc/[pid]/exe.</summary>
    public ByteString Exe;

    /// <summary>/proc/[pid]/cmdline split into an array.</summary>
    public ByteString[]? Args;

    /// <summary>/proc/[pid]/environ split into an array.</summary>
    public ByteString[]? Env;

    /// <summary>The target of /proc/[pid]/cwd.</summary>
    public ByteString CWD;

    /// <summary>The entries of /proc/[pid]/fd with their targets.</summary>
    public FDInfo[]? FDs;

    /// <summary>The start time in nanoseconds since the Unix epoch.</summary>
    public long StartTime;

    /// <summary>/proc/[pid]/root.</summary>
    public ByteString Root;

    /// <summary>Resource limits by name; only RLIMIT_NOFILE so far.</summary>
    public Dictionary<string, Limit>? Limits;

    /// <summary>/proc/[pid]/cgroup split into an array.</summary>
    public CgroupEntry[]? Cgroup;

    /// <summary>/proc/[pid]/status.</summary>
    public Status Status;

    /// <summary>/proc/[pid]/stat.</summary>
    public Stat Stat;

    /// <summary>/proc/[pid]/maps.</summary>
    public Mapping[]? Maps;

    /// <summary>Returns the JSON text that Go's json.Marshal writes for this dump.</summary>
    public string ToJson()
    {
        var w = new JsonObject();
        w.Str("exe", Exe, omitEmpty: true);
        if (Args is { Length: > 0 })
        {
            w.Key("args");
            w.Array(Args, static (sb, a) => GoText.AppendJsonString(sb, a.Span));
        }
        if (Env is { Length: > 0 })
        {
            w.Key("env");
            w.Array(Env, static (sb, a) => GoText.AppendJsonString(sb, a.Span));
        }
        w.Str("cwd", CWD, omitEmpty: true);
        if (FDs is { Length: > 0 })
        {
            w.Key("fdlist");
            w.Array(FDs, static (sb, f) =>
            {
                var o = new JsonObject(sb);
                o.Num("number", f.Number);
                o.Str("path", f.Path, omitEmpty: true);
                o.Num("mode", f.Mode);
                o.End();
            });
        }
        if (StartTime != 0)
        {
            w.Num("clone_ts", StartTime);
        }
        w.Str("root", Root, omitEmpty: true);
        if (Limits is { Count: > 0 })
        {
            w.Key("limits");
            var lo = new JsonObject(w.Sb);
            foreach (KeyValuePair<string, Limit> kv in Limits.OrderBy(kv => Encoding.UTF8.GetBytes(kv.Key), ByteOrder.Instance))
            {
                lo.Key(kv.Key);
                var l = new JsonObject(w.Sb);
                if (kv.Value.Cur != 0)
                {
                    l.Num("cur", kv.Value.Cur);
                }
                if (kv.Value.Max != 0)
                {
                    l.Num("max", kv.Value.Max);
                }
                l.End();
            }
            lo.End();
        }
        if (Cgroup is { Length: > 0 })
        {
            w.Key("cgroup");
            w.Array(Cgroup, static (sb, c) =>
            {
                var o = new JsonObject(sb);
                o.Num("hierarchy_id", c.HierarchyID);
                o.Str("controllers", c.Controllers, omitEmpty: true);
                o.Str("path", c.Path, omitEmpty: true);
                o.End();
            });
        }
        w.Key("status");
        WriteStatus(w.Sb, Status);
        w.Key("stat");
        var st = new JsonObject(w.Sb);
        st.Num("pgid", Stat.PGID);
        st.Num("sid", Stat.SID);
        st.End();
        if (Maps is { Length: > 0 })
        {
            w.Key("maps");
            w.Array(Maps, static (sb, m) =>
            {
                var o = new JsonObject(sb);
                o.Key("address");
                sb.Append("{\"Start\":").Append(m.Address.Start.Value).Append(",\"End\":").Append(m.Address.End.Value).Append('}');
                o.Key("permissions");
                sb.Append("{\"Read\":").Append(B(m.Permissions.Read)).Append(",\"Write\":").Append(B(m.Permissions.Write))
                    .Append(",\"Execute\":").Append(B(m.Permissions.Execute)).Append('}');
                o.Str("private", m.Private, omitEmpty: true);
                o.Num("offset", m.Offset);
                if (m.DevMajor != 0)
                {
                    o.Num("deviceMajor", m.DevMajor);
                }
                if (m.DevMinor != 0)
                {
                    o.Num("deviceMinor", m.DevMinor);
                }
                if (m.Inode != 0)
                {
                    o.Num("inode", m.Inode);
                }
                o.Str("pathname", m.Pathname, omitEmpty: true);
                o.End();
            });
        }
        w.End();
        return w.Sb.ToString();
    }

    private static string B(bool b) => b ? "true" : "false";

    private static void WriteStatus(StringBuilder sb, Status s)
    {
        var o = new JsonObject(sb);
        o.Str("comm", s.Comm, omitEmpty: true);
        o.Num("pid", s.PID);
        o.Num("ppid", s.PPID);
        o.Key("uid");
        WriteIDs(sb, s.UID);
        o.Key("gid");
        WriteIDs(sb, s.GID);
        if (s.VMSize != 0)
        {
            o.Num("vm_size", s.VMSize);
        }
        if (s.VMRSS != 0)
        {
            o.Num("vm_rss", s.VMRSS);
        }
        o.End();
    }

    private static void WriteIDs(StringBuilder sb, UIDGID u)
    {
        var o = new JsonObject(sb);
        o.Num("real", u.Real);
        o.Num("effective", u.Effective);
        o.Num("saved", u.Saved);
        o.Num("filesystem", u.Filesystem);
        o.End();
    }

    private sealed class ByteOrder : IComparer<byte[]>
    {
        public static readonly ByteOrder Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }

    /// <summary>Writes one JSON object with Go's field separators.</summary>
    private struct JsonObject
    {
        public readonly StringBuilder Sb;
        private bool _any;

        public JsonObject()
            : this(new StringBuilder())
        {
        }

        public JsonObject(StringBuilder sb)
        {
            Sb = sb;
            _any = false;
            sb.Append('{');
        }

        public void Key(string name)
        {
            if (_any)
            {
                Sb.Append(',');
            }
            _any = true;
            GoText.AppendJsonString(Sb, name);
            Sb.Append(':');
        }

        public void Str(string name, ByteString v, bool omitEmpty)
        {
            if (omitEmpty && v.IsEmpty)
            {
                return;
            }
            Key(name);
            GoText.AppendJsonString(Sb, v.Span);
        }

        public void Num(string name, long v)
        {
            Key(name);
            Sb.Append(v.ToString(CultureInfo.InvariantCulture));
        }

        public void Num(string name, ulong v)
        {
            Key(name);
            Sb.Append(v.ToString(CultureInfo.InvariantCulture));
        }

        public readonly void Array<T>(T[] items, Action<StringBuilder, T> write)
        {
            Sb.Append('[');
            for (int i = 0; i < items.Length; i++)
            {
                if (i > 0)
                {
                    Sb.Append(',');
                }
                write(Sb, items[i]);
            }
            Sb.Append(']');
        }

        public readonly void End() => Sb.Append('}');
    }
}
