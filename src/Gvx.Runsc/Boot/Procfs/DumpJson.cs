// Decoding of runsc/boot/procfs dumps from JSON, as runsc's ProcfsDump call
// receives them (encoding/json into []procfs.ProcessProcfsDump).

using System.Text;
using System.Text.Json;
using Gvx.Sentry.Limits;

namespace Gvx.Runsc.Boot.Procfs;

public sealed partial class ProcessProcfsDump
{
    /// <summary>Decodes a JSON array of dumps; null for JSON null.</summary>
    public static ProcessProcfsDump[]? ArrayFromJson(JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        return [.. e.EnumerateArray().Select(FromJson)];
    }

    /// <summary>Decodes one dump with encoding/json's field matching.</summary>
    public static ProcessProcfsDump FromJson(JsonElement e)
    {
        var d = new ProcessProcfsDump();
        if (e.ValueKind != JsonValueKind.Object)
        {
            return d;
        }
        foreach (JsonProperty p in e.EnumerateObject())
        {
            JsonElement v = p.Value;
            switch (p.Name.ToLowerInvariant())
            {
                case "exe":
                    d.Exe = Str(v);
                    break;
                case "args":
                    d.Args = StrArray(v);
                    break;
                case "env":
                    d.Env = StrArray(v);
                    break;
                case "cwd":
                    d.CWD = Str(v);
                    break;
                case "fdlist":
                    d.FDs = Arr(v, f => new FDInfo((int)Num(f, "number"), Str(Get(f, "path")), (ushort)Num(f, "mode")));
                    break;
                case "clone_ts":
                    d.StartTime = v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;
                    break;
                case "root":
                    d.Root = Str(v);
                    break;
                case "limits":
                    if (v.ValueKind == JsonValueKind.Object)
                    {
                        d.Limits = [];
                        foreach (JsonProperty l in v.EnumerateObject())
                        {
                            d.Limits[l.Name] = new Limit((ulong)Num(l.Value, "cur"), (ulong)Num(l.Value, "max"));
                        }
                    }
                    break;
                case "cgroup":
                    d.Cgroup = Arr(v, c => new CgroupEntry((uint)Num(c, "hierarchy_id"), Str(Get(c, "controllers")), Str(Get(c, "path"))));
                    break;
                case "status":
                    d.Status = new Status(Str(Get(v, "comm")), (int)Num(v, "pid"), (int)Num(v, "ppid"), Ids(Get(v, "uid")), Ids(Get(v, "gid")), (ulong)Num(v, "vm_size"), (ulong)Num(v, "vm_rss"));
                    break;
                case "stat":
                    d.Stat = new Stat((int)Num(v, "pgid"), (int)Num(v, "sid"));
                    break;
                case "maps":
                    d.Maps = Arr(v, m =>
                    {
                        JsonElement a = Get(m, "address");
                        JsonElement pr = Get(m, "permissions");
                        return new Mapping(
                            new AddrRange(new Addr((ulong)Num(a, "Start")), new Addr((ulong)Num(a, "End"))),
                            new AccessType(Bool(pr, "Read"), Bool(pr, "Write"), Bool(pr, "Execute")),
                            Str(Get(m, "private")),
                            (ulong)Num(m, "offset"),
                            (uint)Num(m, "deviceMajor"),
                            (uint)Num(m, "deviceMinor"),
                            (ulong)Num(m, "inode"),
                            Str(Get(m, "pathname")));
                    });
                    break;
            }
        }
        return d;
    }

    private static JsonElement Get(JsonElement o, string name)
    {
        if (o.ValueKind != JsonValueKind.Object)
        {
            return default;
        }
        JsonElement fold = default;
        foreach (JsonProperty p in o.EnumerateObject())
        {
            if (p.Name == name)
            {
                return p.Value;
            }
            if (fold.ValueKind == JsonValueKind.Undefined && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                fold = p.Value;
            }
        }
        return fold;
    }

    private static decimal Num(JsonElement o, string name) =>
        Get(o, name) is { ValueKind: JsonValueKind.Number } v ? v.GetDecimal() : 0;

    private static bool Bool(JsonElement o, string name) => Get(o, name).ValueKind == JsonValueKind.True;

    private static ByteString Str(JsonElement v) =>
        v.ValueKind == JsonValueKind.String ? ByteString.FromOwned(Encoding.UTF8.GetBytes(v.GetString()!)) : default;

    private static ByteString[]? StrArray(JsonElement v) => Arr(v, Str);

    private static T[]? Arr<T>(JsonElement v, Func<JsonElement, T> f) =>
        v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray().Select(f)] : null;

    private static UIDGID Ids(JsonElement v) =>
        new((uint)Num(v, "real"), (uint)Num(v, "effective"), (uint)Num(v, "saved"), (uint)Num(v, "filesystem"));
}
