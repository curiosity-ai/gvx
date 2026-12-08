// Checks the generated Go type model of spec classes (SpecGenerator) against
// the reflection model that GoTypes builds from FieldInfo.

using System.Reflection;
using System.Text;
using Gvx.Specs;
using Xunit;

namespace Gvx.Tests;

public sealed class SpecTypeModelTests
{
    private static IEnumerable<Type> SpecClasses() =>
        typeof(GoStruct).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(GoStruct)) && !t.IsAbstract && t.GetCustomAttribute<GoNameAttribute>() is not null)
            .OrderBy(t => t.FullName, StringComparer.Ordinal);

    [Fact]
    public void EverySpecClassIsGenerated()
    {
        Type[] types = [.. SpecClasses()];
        Assert.True(types.Length > 100, $"found only {types.Length} spec classes");
        foreach (Type t in types)
        {
            Assert.True(GoTypes.IsGenerated(t), $"{t.FullName} has no generated model");
        }
    }

    [Fact]
    public void GeneratedModelMatchesReflection()
    {
        foreach (Type t in SpecClasses())
        {
            string want = Describe(GoTypes.ReflectStructOf(t));
            string got = Describe(GoTypes.StructOf(t));
            Assert.Equal(want, got);
        }
    }

    [Fact]
    public void GeneratedAccessorsRoundTrip()
    {
        // Copying through the accessors and comparing through them must agree
        // with the reflection accessors on a decoded spec.
        var spec = new Spec();
        string? err = SpecJson.Unmarshal("""
            {"ociVersion":"1.0.0","process":{"terminal":true,"user":{"uid":1,"gid":2,"additionalGids":[3]},"args":["/a","b"],"env":["X=1"],"cwd":"/",
            "capabilities":{"bounding":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":5,"soft":4}],"oomScoreAdj":7},
            "root":{"path":"rootfs","readonly":true},"hostname":"h","mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["ro"]}],
            "annotations":{"k":"v"},"linux":{"namespaces":[{"type":"pid"}],"resources":{"memory":{"limit":10},"cpu":{"shares":3}},
            "uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"b"}}}
            """u8, spec);
        Assert.Null(err);
        var copy = spec.DeepCopy<Spec>();
        Assert.True(copy.DeepEquals(spec));
        Assert.Equal(SpecJson.Marshal(spec), SpecJson.Marshal(copy));
        GoStructType reflected = GoTypes.ReflectStructOf(typeof(Spec));
        Assert.True(GoTypes.DeepEqual(spec, copy, reflected));
        copy.Process!.Args![0] = "/z";
        Assert.False(copy.DeepEquals(spec));
        Assert.False(GoTypes.DeepEqual(spec, copy, reflected));
    }

    private static string Describe(GoStructType st)
    {
        var sb = new StringBuilder();
        sb.Append(st.Name).Append(' ').Append(st.Clr.FullName).Append('\n');
        foreach (GoField f in st.Fields)
        {
            sb.Append("  ").Append(f.GoName).Append(" json=").Append(f.JsonName).Append(" omit=").Append(f.OmitEmpty)
                .Append(" embedded=").Append(f.Embedded).Append(" type=");
            DescribeType(sb, f.Type, 0);
            sb.Append('\n');
        }
        return sb.ToString();
    }

    private static void DescribeType(StringBuilder sb, GoType t, int depth)
    {
        sb.Append(t.Kind).Append(':').Append(t.Name);
        switch (t)
        {
            case GoScalar s:
                sb.Append('{').Append(s.Clr.FullName).Append(',').Append(s.Bits).Append('}');
                break;
            case GoPtr p:
                sb.Append('<');
                DescribeType(sb, p.Elem, depth);
                sb.Append('>');
                break;
            case GoSlice sl:
                sb.Append('<');
                DescribeType(sb, sl.Elem, depth);
                sb.Append('>');
                break;
            case GoMap m:
                sb.Append('<');
                DescribeType(sb, m.Elem, depth);
                sb.Append('>');
                break;
            case GoStructType st when depth < 3:
                sb.Append('{');
                foreach (GoField f in st.Fields)
                {
                    sb.Append(f.GoName).Append('=');
                    DescribeType(sb, f.Type, depth + 1);
                    sb.Append(';');
                }
                sb.Append('}');
                break;
        }
    }
}
