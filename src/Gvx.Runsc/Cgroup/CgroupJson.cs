// Port of the CgroupJSON type of runsc/cgroup/cgroup.go: a Cgroup encoded
// with its kind, as {"cgroupv1": {...}}, {"cgroupv2": {...}}, or
// {"cgroupsystemd": {...}}.

using System.Buffers;
using System.Text;
using Gvx.Specs;

namespace Gvx.Runsc.Cgroup;

/// <summary>A Cgroup that encodes its kind in JSON (Go: CgroupJSON).</summary>
public sealed class CgroupJSON
{
    public ICgroup? Cgroup { get; set; }

    /// <summary>json.Marshal of the value: the cgroup under a key that names its kind.</summary>
    public byte[] MarshalJSON()
    {
        (string key, GoStruct? value) = Cgroup switch
        {
            null => ("cgroupunknown", null),
            CgroupV1 v1 => ("cgroupv1", v1),
            CgroupV2 v2 => ("cgroupv2", v2),
            CgroupSystemd sd => ("cgroupsystemd", (GoStruct)sd),
            _ => throw new InvalidOperationException("unknown cgroup type"),
        };
        var w = new ArrayBufferWriter<byte>();
        w.Write(Encoding.UTF8.GetBytes($"{{\"{key}\":"));
        w.Write(SpecJson.Marshal(value));
        w.Write("}"u8);
        return w.WrittenSpan.ToArray();
    }

    /// <summary>json.Unmarshal into the value. Returns Go's error text, or null.</summary>
    public string? UnmarshalJSON(ReadOnlySpan<byte> data)
    {
        if (GoJsonSyntax.Validate(data) is { } err)
        {
            return err;
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        if (data[pos] == 'n')
        {
            Cgroup = null;
            return null;
        }
        if (data[pos] != '{')
        {
            return $"json: cannot unmarshal {GoJsonSyntax.KindOf(data[pos])} into Go value of type map[string]jsontext.Value";
        }
        // Later duplicates win, as in a Go map.
        var raw = new Dictionary<string, (int Start, int End)>(StringComparer.Ordinal);
        pos = GoJsonSyntax.SkipSpace(data, pos + 1);
        while (data[pos] != '}')
        {
            int end = GoJsonSyntax.SkipString(data, pos);
            string key = GoJsonSyntax.Unquote(data[pos..end]);
            pos = GoJsonSyntax.SkipSpace(data, GoJsonSyntax.SkipSpace(data, end) + 1);
            int vend = GoJsonSyntax.SkipValue(data, pos);
            raw[key] = (pos, vend);
            pos = GoJsonSyntax.SkipSpace(data, vend);
            if (data[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(data, pos + 1);
            }
        }

        ICgroup? cg = null;
        if (raw.TryGetValue("cgroupv1", out (int, int) r1))
        {
            var v1 = new CgroupV1();
            if (Decode(data, r1, v1) is { } e)
            {
                return e;
            }
            cg = v1;
        }
        else if (raw.TryGetValue("cgroupv2", out (int, int) r2))
        {
            var v2 = new CgroupV2();
            if (Decode(data, r2, v2) is { } e)
            {
                return e;
            }
            cg = v2;
        }
        else if (raw.TryGetValue("cgroupsystemd", out (int, int) r3))
        {
            var sd = new CgroupSystemd();
            if (Decode(data, r3, sd) is { } e)
            {
                return e;
            }
            cg = sd;
        }
        Cgroup = cg;
        return null;
    }

    private static string? Decode(ReadOnlySpan<byte> data, (int Start, int End) r, GoStruct target) =>
        SpecJson.Unmarshal(data[r.Start..r.End], target);
}
