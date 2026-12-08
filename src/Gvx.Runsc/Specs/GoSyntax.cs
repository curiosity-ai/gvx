// fmt's %#v (Go-syntax representation) of spec values, for the error text of
// runsc/specutils/restore.go.
//
// A pointer at the top level prints as &T{...}; a pointer inside a value
// prints as (*T)(0x...) with its address. Go's addresses depend on the run,
// so the port prints a fixed address (see docs/port/divergences.md).

using System.Collections;
using System.Globalization;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Gvx;

namespace Gvx.Specs;

/// <summary>fmt %#v of spec values.</summary>
public static class GoSyntax
{
    /// <summary>The address the port prints for a non-nil pointer inside a value.</summary>
    public const string FakeAddress = "0xc000000000";

    /// <summary>%#v of a struct value.</summary>
    public static string Of(GoStruct v) => Format(v, GoTypes.StructOf(v.GetType()));

    /// <summary>%#v of a pointer to a struct (&amp;T{...} or (*T)(nil)).</summary>
    public static string OfPtr<[DynamicallyAccessedMembers(GoStruct.Members)] T>(T? v)
        where T : GoStruct => Format(v, new GoPtr(GoTypes.StructOf(typeof(T))));

    /// <summary>%#v of a slice of structs.</summary>
    public static string OfList<[DynamicallyAccessedMembers(GoStruct.Members)] T>(List<T>? v)
        where T : GoStruct => Format(v, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)));

    /// <summary>%#v of a []string.</summary>
    public static string OfStrings(List<string>? v) => Format(v, new GoSlice(new GoScalar(GoKind.String, "string", typeof(string), 0), typeof(List<string>)));

    /// <summary>%#v of a map[string]string.</summary>
    public static string OfStringMap(Dictionary<string, string>? v) =>
        Format(v, new GoMap(new GoScalar(GoKind.String, "string", typeof(string), 0), typeof(Dictionary<string, string>)));

    /// <summary>%#v of a string.</summary>
    public static string OfString(string v) => GoText.Quote(v);

    /// <summary>%#v of a bool.</summary>
    public static string OfBool(bool v) => v ? "true" : "false";

    internal static string Format(object? v, GoType t)
    {
        var sb = new StringBuilder();
        if (t is GoPtr p && p.Elem is GoStructType)
        {
            if (v is null)
            {
                sb.Append("(*").Append(p.Elem.Name).Append(")(nil)");
            }
            else
            {
                sb.Append('&');
                Append(sb, v, p.Elem);
            }
            return sb.ToString();
        }
        Append(sb, v, t);
        return sb.ToString();
    }

    private static void Append(StringBuilder sb, object? v, GoType t)
    {
        switch (t.Kind)
        {
            case GoKind.String:
                GoText.AppendQuote(sb, (string?)v ?? "");
                return;
            case GoKind.Bool:
                sb.Append((bool)v! ? "true" : "false");
                return;
            case GoKind.Int:
                sb.Append(GoScalar.ToInt(v!).ToString(CultureInfo.InvariantCulture));
                return;
            case GoKind.Uint:
                sb.Append("0x").Append(GoScalar.ToUint(v!).ToString("x", CultureInfo.InvariantCulture));
                return;
            case GoKind.Ptr:
                sb.Append("(*").Append(((GoPtr)t).Elem.Name).Append(")(").Append(v is null ? "nil" : FakeAddress).Append(')');
                return;
            case GoKind.Slice:
            {
                sb.Append(t.Name);
                if (v is null)
                {
                    sb.Append("(nil)");
                    return;
                }
                var l = (IList)v;
                sb.Append('{');
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(", ");
                    }
                    Append(sb, l[i], ((GoSlice)t).Elem);
                }
                sb.Append('}');
                return;
            }
            case GoKind.Map:
            {
                sb.Append(t.Name);
                if (v is null)
                {
                    sb.Append("(nil)");
                    return;
                }
                var entries = new List<(string Key, object? Value)>();
                foreach (DictionaryEntry e in (IDictionary)v)
                {
                    entries.Add(((string)e.Key, e.Value));
                }
                entries.Sort((a, b) => GoText.CompareUtf8(a.Key, b.Key));
                sb.Append('{');
                for (int i = 0; i < entries.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(", ");
                    }
                    GoText.AppendQuote(sb, entries[i].Key);
                    sb.Append(':');
                    Append(sb, entries[i].Value, ((GoMap)t).Elem);
                }
                sb.Append('}');
                return;
            }
            case GoKind.Struct:
            {
                var st = (GoStructType)t;
                sb.Append(st.Name).Append('{');
                for (int i = 0; i < st.Fields.Length; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(", ");
                    }
                    GoField f = st.Fields[i];
                    sb.Append(f.Embedded ? f.Type.Name[(f.Type.Name.LastIndexOf('.') + 1)..] : f.GoName).Append(':');
                    Append(sb, f.Get(v!), f.Type);
                }
                sb.Append('}');
                return;
            }
            default:
                AppendAny(sb, v);
                return;
        }
    }

    /// <summary>%+v of a pointer to a struct (&amp;{...} or &lt;nil&gt;).</summary>
    public static string PlusVPtr<[DynamicallyAccessedMembers(GoStruct.Members)] T>(T? v)
        where T : GoStruct => VPtr(v, names: true);

    /// <summary>%v (or %+v with names) of a pointer to a struct (&amp;{...} or &lt;nil&gt;).</summary>
    public static string VPtr<[DynamicallyAccessedMembers(GoStruct.Members)] T>(T? v, bool names = false)
        where T : GoStruct
    {
        if (v is null)
        {
            return "<nil>";
        }
        var sb = new StringBuilder("&");
        AppendPlusV(sb, v, GoTypes.StructOf(typeof(T)), names);
        return sb.ToString();
    }

    /// <summary>%+v of a struct value.</summary>
    public static string PlusV(GoStruct v)
    {
        var sb = new StringBuilder();
        AppendPlusV(sb, v, GoTypes.StructOf(v.GetType()), names: true);
        return sb.ToString();
    }

    /// <summary>%v of a struct value.</summary>
    public static string V(GoStruct v)
    {
        var sb = new StringBuilder();
        AppendPlusV(sb, v, GoTypes.StructOf(v.GetType()), names: false);
        return sb.ToString();
    }

    /// <summary>%v of a slice of structs.</summary>
    public static string VList<[DynamicallyAccessedMembers(GoStruct.Members)] T>(List<T>? v)
        where T : GoStruct
    {
        var sb = new StringBuilder();
        AppendPlusV(sb, v, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)), names: false);
        return sb.ToString();
    }

    private static void AppendPlusV(StringBuilder sb, object? v, GoType t, bool names)
    {
        switch (t.Kind)
        {
            case GoKind.String:
                sb.Append((string?)v ?? "");
                return;
            case GoKind.Bool:
                sb.Append((bool)v! ? "true" : "false");
                return;
            case GoKind.Int:
                sb.Append(GoScalar.ToInt(v!).ToString(CultureInfo.InvariantCulture));
                return;
            case GoKind.Uint:
                sb.Append(GoScalar.ToUint(v!).ToString(CultureInfo.InvariantCulture));
                return;
            case GoKind.Ptr:
                sb.Append(v is null ? "<nil>" : FakeAddress);
                return;
            case GoKind.Slice:
            {
                sb.Append('[');
                if (v is IList l)
                {
                    for (int i = 0; i < l.Count; i++)
                    {
                        if (i > 0)
                        {
                            sb.Append(' ');
                        }
                        AppendPlusV(sb, l[i], ((GoSlice)t).Elem, names);
                    }
                }
                sb.Append(']');
                return;
            }
            case GoKind.Map:
            {
                sb.Append("map[");
                if (v is IDictionary d)
                {
                    var keys = new List<string>();
                    foreach (DictionaryEntry e in d)
                    {
                        keys.Add((string)e.Key);
                    }
                    keys.Sort(GoText.CompareUtf8);
                    for (int i = 0; i < keys.Count; i++)
                    {
                        if (i > 0)
                        {
                            sb.Append(' ');
                        }
                        sb.Append(keys[i]).Append(':');
                        AppendPlusV(sb, d[keys[i]], ((GoMap)t).Elem, names);
                    }
                }
                sb.Append(']');
                return;
            }
            case GoKind.Struct:
            {
                var st = (GoStructType)t;
                sb.Append('{');
                for (int i = 0; i < st.Fields.Length; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(' ');
                    }
                    GoField f = st.Fields[i];
                    if (names)
                    {
                        sb.Append(f.Embedded ? f.Type.Name[(f.Type.Name.LastIndexOf('.') + 1)..] : f.GoName).Append(':');
                    }
                    AppendPlusV(sb, f.Get(v!), f.Type, names);
                }
                sb.Append('}');
                return;
            }
            default:
                if (v is null)
                {
                    sb.Append("<nil>");
                }
                else
                {
                    sb.Append(GoText.FormatJsonValue(v));
                }
                return;
        }
    }

    private static void AppendAny(StringBuilder sb, object? v)
    {
        switch (v)
        {
            case null:
                sb.Append("interface {}(nil)");
                return;
            case string s:
                GoText.AppendQuote(sb, s);
                return;
            case bool b:
                sb.Append(b ? "true" : "false");
                return;
            case double d:
                sb.Append(GoText.FormatFloatV(d));
                return;
            case List<object?> l:
                sb.Append("[]interface {}{");
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(", ");
                    }
                    AppendAny(sb, l[i]);
                }
                sb.Append('}');
                return;
            case Dictionary<string, object?> m:
            {
                sb.Append("map[string]interface {}{");
                bool first = true;
                foreach (string k in m.Keys.Order(Comparer<string>.Create(GoText.CompareUtf8)))
                {
                    if (!first)
                    {
                        sb.Append(", ");
                    }
                    first = false;
                    GoText.AppendQuote(sb, k);
                    sb.Append(':');
                    AppendAny(sb, m[k]);
                }
                sb.Append('}');
                return;
            }
        }
    }
}
