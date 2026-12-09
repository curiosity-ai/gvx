// Port of pkg/rungvx/format.go: --format handling for list, inspect, and
// single-item output, and the prune confirmation prompt.

using System.Diagnostics.CodeAnalysis;
using System.Text;
using Gvx.Rungvx.Template;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    /// <summary>A tabwriter.NewWriter(w, 10, 1, 3, ' ', 0) table.</summary>
    internal static TabWriter NewTable() => new(10, 3, (byte)' ');

    /// <summary>
    /// compileFormatTemplate: "table" alone gives (null, true); "table TEMPLATE"
    /// sets isTable. Returns false and Go's error text on a parse error.
    /// </summary>
    internal static bool CompileFormatTemplate(string raw, out FormatTemplate? tmpl, out bool isTable, out string? err)
    {
        tmpl = null;
        err = null;
        string spec = GoText.TrimSpace(raw);
        isTable = false;
        if (spec == "table")
        {
            isTable = true;
            return true;
        }
        if (spec.StartsWith("table ", StringComparison.Ordinal) || spec.StartsWith("table\t", StringComparison.Ordinal))
        {
            isTable = true;
            spec = GoText.TrimSpace(spec["table".Length..]);
        }
        spec = UnescapeOutsideActions(spec);
        tmpl = FormatTemplate.Parse(spec, out err);
        if (tmpl is null)
        {
            isTable = false;
            return false;
        }
        return true;
    }

    internal static string UnescapeOutsideActions(string s)
    {
        var b = new StringBuilder(s.Length);
        bool inAction = false;
        for (int i = 0; i < s.Length; i++)
        {
            if (!inAction && i + 1 < s.Length && s[i] == '{' && s[i + 1] == '{')
            {
                inAction = true;
                b.Append("{{");
                i++;
                continue;
            }
            if (inAction && i + 1 < s.Length && s[i] == '}' && s[i + 1] == '}')
            {
                inAction = false;
                b.Append("}}");
                i++;
                continue;
            }
            if (!inAction && i + 1 < s.Length && s[i] == '\\')
            {
                if (s[i + 1] == 't')
                {
                    b.Append('\t');
                    i++;
                    continue;
                }
                if (s[i + 1] == 'n')
                {
                    b.Append('\n');
                    i++;
                    continue;
                }
            }
            b.Append(s[i]);
        }
        return b.ToString();
    }

    /// <summary>json.Encoder (SetEscapeHTML(false)).Encode of one value: compact JSON and a newline.</summary>
    internal static string JsonLine(GoStruct item) => JsonNoHtmlEscape(SpecJson.Marshal(item)) + "\n";

    /// <summary>json.MarshalIndent(items, "", "    ") of a slice of structs.</summary>
    internal static string JsonIndentList<[DynamicallyAccessedMembers(GoStruct.Members)] T>(List<T> items)
        where T : GoStruct
    {
        var w = new System.Buffers.ArrayBufferWriter<byte>();
        SpecJson.WriteValue(w, items, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)));
        return Encoding.UTF8.GetString(SpecJson.Indent(w.WrittenSpan, "", "    "));
    }

    /// <summary>json.MarshalIndent(item, "", "    ") of a struct.</summary>
    internal static string JsonIndent(GoStruct item) => Encoding.UTF8.GetString(SpecJson.MarshalIndent(item, "", "    "));

    private static string Execute(FormatTemplate tmpl, GoStruct item)
    {
        var line = new StringBuilder();
        tmpl.Execute(line, TV.Of(item));
        return line.ToString();
    }

    /// <summary>renderListFormat. Returns a usage error text, or null; write errors propagate.</summary>
    internal static string? RenderListFormat<T>(Stream w, string formatSpec, List<T> items, Action<Stream> writeDefaultTable)
        where T : GoStruct
    {
        string spec = GoText.TrimSpace(formatSpec);
        if (spec is "" or "table")
        {
            writeDefaultTable(w);
            return null;
        }
        if (spec == "json")
        {
            var sb = new StringBuilder();
            foreach (T item in items)
            {
                sb.Append(JsonLine(item));
            }
            w.Write(Encoding.UTF8.GetBytes(sb.ToString()));
            return null;
        }
        if (!CompileFormatTemplate(spec, out FormatTemplate? tmpl, out bool isTable, out string? err))
        {
            return "invalid --format template: " + err;
        }
        if (tmpl is null)
        {
            writeDefaultTable(w);
            return null;
        }
        return WriteTemplateLines(w, tmpl, isTable, items);
    }

    private static string? WriteTemplateLines<T>(Stream w, FormatTemplate tmpl, bool isTable, List<T> items)
        where T : GoStruct
    {
        TabWriter? tw = isTable ? NewTable() : null;
        var outv = new StringBuilder();
        foreach (T item in items)
        {
            string line;
            try
            {
                line = Execute(tmpl, item);
            }
            catch (TemplateExecException e)
            {
                // Go writes the lines before the failing item; with a table
                // they stay buffered in the tabwriter and are lost.
                if (tw is null)
                {
                    w.Write(Encoding.UTF8.GetBytes(outv.ToString()));
                }
                return "evaluate --format template: " + e.Message;
            }
            if (tw is not null)
            {
                tw.Write(line + "\n");
            }
            else
            {
                outv.Append(line).Append('\n');
            }
        }
        string text = tw is not null ? tw.Flush() : outv.ToString();
        w.Write(Encoding.UTF8.GetBytes(text));
        return null;
    }

    /// <summary>renderInspectFormat.</summary>
    internal static string? RenderInspectFormat<[DynamicallyAccessedMembers(GoStruct.Members)] T>(Stream w, string formatSpec, List<T> items)
        where T : GoStruct
    {
        string spec = GoText.TrimSpace(formatSpec);
        if (spec is "" or "json")
        {
            w.Write(Encoding.UTF8.GetBytes(JsonIndentList(items) + "\n"));
            return null;
        }
        if (!CompileFormatTemplate(spec, out FormatTemplate? tmpl, out bool isTable, out string? err))
        {
            return "invalid --format template: " + err;
        }
        if (tmpl is null)
        {
            return $"invalid --format {GoText.Quote(formatSpec)}: table requires a Go template expression";
        }
        return WriteTemplateLines(w, tmpl, isTable, items);
    }

    /// <summary>renderSingleFormat.</summary>
    internal static string? RenderSingleFormat(Stream w, string formatSpec, GoStruct item, Action<Stream> writeDefault)
    {
        string spec = GoText.TrimSpace(formatSpec);
        if (spec is "" or "table")
        {
            writeDefault(w);
            return null;
        }
        if (spec == "json")
        {
            w.Write(Encoding.UTF8.GetBytes(JsonIndent(item) + "\n"));
            return null;
        }
        if (!CompileFormatTemplate(spec, out FormatTemplate? tmpl, out bool isTable, out string? err))
        {
            return "invalid --format template: " + err;
        }
        if (tmpl is null)
        {
            writeDefault(w);
            return null;
        }
        string line;
        try
        {
            line = Execute(tmpl, item);
        }
        catch (TemplateExecException e)
        {
            return "evaluate --format template: " + e.Message;
        }
        if (isTable)
        {
            TabWriter tw = NewTable();
            tw.Write(line + "\n");
            w.Write(Encoding.UTF8.GetBytes(tw.Flush()));
            return null;
        }
        w.Write(Encoding.UTF8.GetBytes(line + "\n"));
        return null;
    }

    /// <summary>confirmPrune.</summary>
    internal static bool ConfirmPrune(Stream? stdin, Stream stdout, bool force, string warning)
    {
        if (force)
        {
            return true;
        }
        stdin ??= new MemoryStream();
        Fprintf(stdout, $"WARNING! {warning}\nAre you sure you want to continue? [y/N] ");
        string ans = Gvx.Oci.Terminal.ReadLine(stdin);
        return GoText.TrimSpace(ans).ToLowerInvariant() is "y" or "yes";
    }
}
