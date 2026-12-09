// Port of pkg/rungvx/net_policy.go: the net-policy command and NAT policy
// files in JSON or YAML. gopkg.in/yaml.v3 is not ported; YamlLite reads the
// YAML subset a policy needs (see docs/port/divergences.md).

using System.Text;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Runsc;

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    private const string NetPolicyGetUsage = "rungvx net-policy get -S <socket>|-n <name>";
    private const string NetPolicyReplaceUsage = "rungvx net-policy replace -S <socket>|-n <name> --file FILE";

    private static Command NetPolicyCommand() => new(
        "net-policy",
        [],
        "Read or replace the host NAT firewall policy of a running sandbox.",
        [NetPolicyGetUsage, NetPolicyReplaceUsage],
        NetPolicySubcommand);

    private static int NetPolicySubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            System.IO.Stream w = args.Length == 0 ? streams.Stderr : streams.Stdout;
            Fprintf(w, $"Usage: {NetPolicyGetUsage}\n       {NetPolicyReplaceUsage}\n");
            return args.Length == 0 ? 2 : 0;
        }
        string cmdName = "net-policy " + args[0];
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        string method, capability;
        var file = new StringValue();
        switch (args[0])
        {
            case "get":
                (method, capability) = (Method.NATPolicyGet, Cap.NATPolicyRead);
                break;
            case "replace":
                (method, capability) = (Method.NATPolicySet, Cap.NATPolicyWrite);
                fs.StringVar(file, "file", "", "Replacement NAT firewall policy file (.json, .yaml, or .yml)");
                break;
            default:
                return ControlUsageError(streams.Stderr, "net-policy", $"unknown subcommand {GoText.Quote(args[0])} (want get or replace)");
        }
        if (ParseImageFlags(fs, args[1..], out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(streams.Stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        NATPolicyState? @params = null;
        if (method == Method.NATPolicySet)
        {
            if (file.Value.Length == 0)
            {
                return ControlUsageError(streams.Stderr, cmdName, "specify --file FILE");
            }
            NATPolicyConfig policy;
            try
            {
                policy = ReadNATPolicyFile(file.Value);
            }
            catch (RungvxException e)
            {
                return ControlUsageError(streams.Stderr, cmdName, "--file: " + e.Message);
            }
            @params = new NATPolicyState { Policy = Encoding.UTF8.GetBytes(policy.ToJson()) };
        }
        ControlClient client;
        try
        {
            client = target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        try
        {
            if (!client.HasCapability(capability))
            {
                return ControlFail(streams.Stderr, cmdName, ProtoException.New(ErrorCode.ForbiddenByPolicy, $"control server did not advertise {GoText.Quote(capability)}"));
            }
            var state = new NATPolicyState();
            Call(target, ctx, client, method, @params, state);
            if (state.Policy is null || state.Policy.Length == 0)
            {
                return ControlFail(streams.Stderr, cmdName, ProtoException.New(ErrorCode.Internal, "control response has no policy field"));
            }
            streams.Stdout.Write(state.Policy);
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        finally
        {
            client.Close();
        }
    }

    /// <summary>readNATPolicyFile: a policy from a .json, .yaml, or .yml file.</summary>
    internal static NATPolicyConfig ReadNATPolicyFile(string path)
    {
        string ext = OperatingSystem.IsWindows() ? WinExt(path) : GoPathExt(path);
        bool yaml;
        switch (ext.ToLowerInvariant())
        {
            case ".json":
                yaml = false;
                break;
            case ".yaml" or ".yml":
                yaml = true;
                break;
            case "":
                throw new RungvxException($"policy file {GoText.Quote(path)} has no extension; expected .json, .yaml, or .yml");
            default:
                throw new RungvxException($"unsupported policy file extension {GoText.Quote(ext)}; expected .json, .yaml, or .yml");
        }
        byte[] data;
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Read);
            data = ReadLimited(f, (64 << 10) + 1);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException(Gvx.Oci.OciErrors.PathError("open", path, e).Message, e);
        }
        try
        {
            return yaml ? ParseYAMLNATPolicy(data) : ParseJsonPolicy(data);
        }
        catch (RungvxException e)
        {
            throw new RungvxException($"read {GoText.Quote(path)}: {e.Message}", e);
        }
    }

    private static string GoPathExt(string path)
    {
        for (int i = path.Length - 1; i >= 0 && path[i] != '/'; i--)
        {
            if (path[i] == '.')
            {
                return path[i..];
            }
        }
        return "";
    }

    private static string WinExt(string path)
    {
        for (int i = path.Length - 1; i >= 0 && path[i] is not '/' and not '\\' and not ':'; i--)
        {
            if (path[i] == '.')
            {
                return path[i..];
            }
        }
        return "";
    }

    internal static byte[] ReadLimited(System.IO.Stream r, int limit)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[8192];
        while (ms.Length < limit)
        {
            int n = r.Read(buf, 0, (int)Math.Min(buf.Length, limit - ms.Length));
            if (n == 0)
            {
                break;
            }
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    private static NATPolicyConfig ParseJsonPolicy(byte[] data)
    {
        GoError? err = NatPolicy.ParseNATPolicy(data, out NATPolicyConfig cfg);
        if (err is not null)
        {
            throw new RungvxException(err.Message);
        }
        return cfg;
    }

    /// <summary>parseYAMLNATPolicy: one YAML document of strings, mappings, and sequences.</summary>
    internal static NATPolicyConfig ParseYAMLNATPolicy(byte[] data)
    {
        const int maxYAMLBytes = 64 << 10;
        if (data.Length > maxYAMLBytes)
        {
            throw new RungvxException("NAT policy exceeds 64 KiB");
        }
        List<YamlNode> docs;
        try
        {
            docs = YamlLite.ParseDocuments(data);
        }
        catch (YamlLite.YamlException e)
        {
            throw new RungvxException("parse YAML policy: " + e.Message);
        }
        if (docs.Count == 0)
        {
            throw new RungvxException("parse YAML policy: EOF");
        }
        if (docs.Count > 1)
        {
            throw new RungvxException("NAT policy must contain one YAML document");
        }
        object? value = PolicyYAMLValue(docs[0], 0);
        var sb = new StringBuilder();
        AppendGoJson(sb, value);
        return ParseJsonPolicy(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static object? PolicyYAMLValue(YamlNode n, int depth)
    {
        if (depth > 4)
        {
            throw new RungvxException($"YAML line {n.Line}: policy nesting exceeds four levels");
        }
        switch (n.Kind)
        {
            case YamlKind.Mapping when n.Tag == "!!map":
            {
                var fields = new Dictionary<string, object?>();
                for (int i = 0; i < n.Content.Count; i += 2)
                {
                    YamlNode key = n.Content[i];
                    if (key.Kind != YamlKind.Scalar || key.Tag != "!!str")
                    {
                        throw new RungvxException($"YAML line {key.Line}: expected a string field name");
                    }
                    if (fields.ContainsKey(key.Value))
                    {
                        throw new RungvxException($"YAML line {key.Line}: duplicate field {GoText.Quote(key.Value)}");
                    }
                    fields[key.Value] = PolicyYAMLValue(n.Content[i + 1], depth + 1);
                }
                return fields;
            }
            case YamlKind.Sequence when n.Tag == "!!seq":
            {
                var items = new List<object?>(n.Content.Count);
                foreach (YamlNode item in n.Content)
                {
                    items.Add(PolicyYAMLValue(item, depth + 1));
                }
                return items;
            }
            case YamlKind.Scalar when n.Tag == "!!str":
                return n.Value;
        }
        throw new RungvxException($"YAML line {n.Line}: expected a mapping, sequence, or string");
    }

    // json.Marshal of map[string]any, []any, and string values: sorted keys.
    private static void AppendGoJson(StringBuilder sb, object? v)
    {
        switch (v)
        {
            case Dictionary<string, object?> m:
            {
                var keys = m.Keys.ToList();
                keys.Sort(string.CompareOrdinal);
                sb.Append('{');
                for (int i = 0; i < keys.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }
                    GoText.AppendJsonString(sb, keys[i]);
                    sb.Append(':');
                    AppendGoJson(sb, m[keys[i]]);
                }
                sb.Append('}');
                break;
            }
            case List<object?> l:
                sb.Append('[');
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }
                    AppendGoJson(sb, l[i]);
                }
                sb.Append(']');
                break;
            case string s:
                GoText.AppendJsonString(sb, s);
                break;
            default:
                sb.Append("null");
                break;
        }
    }
}

/// <summary>yaml.Kind subset.</summary>
internal enum YamlKind
{
    Scalar,
    Mapping,
    Sequence,
    Alias,
}

/// <summary>yaml.Node subset: kind, short tag, value, children, and 1-based line.</summary>
internal sealed class YamlNode(YamlKind kind, string tag, int line)
{
    public YamlKind Kind = kind;
    public string Tag = tag;
    public string Value = "";
    public int Line = line;
    public List<YamlNode> Content = [];
}

/// <summary>
/// A YAML reader for the subset NAT policies use: block mappings and
/// sequences, single-line flow collections, plain and quoted scalars,
/// comments, anchors, aliases, tags, and document markers. It resolves
/// plain scalar tags as yaml.v3 does. Block scalars and multi-line flow
/// collections or plain scalars are rejected.
/// </summary>
internal static class YamlLite
{
    internal sealed class YamlException(string message) : Exception(message);

    private struct Line
    {
        public int No;
        public int Indent;
        public string Text;
    }

    public static List<YamlNode> ParseDocuments(byte[] data)
    {
        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(data);
        }
        catch (DecoderFallbackException)
        {
            throw new YamlException("yaml: invalid Unicode character");
        }
        if (text.StartsWith((char)0xFEFF))
        {
            text = text[1..];
        }
        string[] raw = text.Split('\n');
        var docs = new List<List<Line>>();
        List<Line>? cur = null;
        bool ended = false;
        for (int i = 0; i < raw.Length; i++)
        {
            string l = raw[i].TrimEnd('\r');
            int no = i + 1;
            if (l == "---" || l.StartsWith("--- ", StringComparison.Ordinal) || l.StartsWith("---\t", StringComparison.Ordinal))
            {
                cur = [];
                docs.Add(cur);
                ended = false;
                l = l.Length > 3 ? new string(' ', 4) + l[4..] : "";
            }
            else if (l == "..." || l.StartsWith("... ", StringComparison.Ordinal))
            {
                ended = true;
                cur = null;
                continue;
            }
            string body = StripComment(l, no);
            int indent = 0;
            while (indent < body.Length && body[indent] == ' ')
            {
                indent++;
            }
            if (indent == body.Length || body[indent..].Trim().Length == 0)
            {
                continue;
            }
            if (body[indent] == '\t')
            {
                throw new YamlException($"yaml: line {no}: found character that cannot start any token");
            }
            if (cur is null)
            {
                if (ended && body[indent] == '%')
                {
                    continue;
                }
                cur = [];
                docs.Add(cur);
            }
            cur.Add(new Line { No = no, Indent = indent, Text = body[indent..].TrimEnd(' ', '\t') });
        }
        var nodes = new List<YamlNode>();
        foreach (List<Line> d in docs)
        {
            if (d.Count == 0)
            {
                nodes.Add(new YamlNode(YamlKind.Scalar, "!!null", 1));
                continue;
            }
            int pos = 0;
            YamlNode n = ParseBlock(d, ref pos, d[0].Indent, new Dictionary<string, YamlNode>());
            if (pos < d.Count)
            {
                throw new YamlException($"yaml: line {d[pos].No}: did not find expected <document start>");
            }
            nodes.Add(n);
        }
        return nodes;
    }

    private static string StripComment(string l, int no)
    {
        char quote = '\0';
        for (int i = 0; i < l.Length; i++)
        {
            char c = l[i];
            if (quote != '\0')
            {
                if (quote == '"' && c == '\\')
                {
                    i++;
                }
                else if (c == quote)
                {
                    if (quote == '\'' && i + 1 < l.Length && l[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        quote = '\0';
                    }
                }
                continue;
            }
            if (c == '#' && (i == 0 || l[i - 1] is ' ' or '\t'))
            {
                return l[..i];
            }
            if (c is '"' or '\'' && (i == 0 || l[i - 1] is ' ' or '\t' or '[' or '{' or ',' or ':' or '-'))
            {
                quote = c;
            }
        }
        if (quote != '\0')
        {
            throw new YamlException($"yaml: line {no}: found unexpected end of stream");
        }
        return l;
    }

    // Finds the ": " (or trailing ":") that ends a block mapping key, or -1.
    private static int FindMappingColon(string s)
    {
        int i = 0;
        if (s.Length > 0 && s[0] is '"' or '\'')
        {
            char q = s[0];
            i = 1;
            while (i < s.Length)
            {
                if (q == '"' && s[i] == '\\')
                {
                    i += 2;
                    continue;
                }
                if (s[i] == q)
                {
                    if (q == '\'' && i + 1 < s.Length && s[i + 1] == '\'')
                    {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i++;
            }
            i++;
            while (i < s.Length && s[i] == ' ')
            {
                i++;
            }
            return i < s.Length && s[i] == ':' && (i + 1 == s.Length || s[i + 1] is ' ' or '\t') ? i : -1;
        }
        if (s.Length > 0 && s[0] is '[' or '{' or '|' or '>' or '*')
        {
            return -1;
        }
        int depth = 0;
        for (; i < s.Length; i++)
        {
            switch (s[i])
            {
                case '[' or '{' when i == 0 || s[i - 1] is ' ' or '\t' or '[' or '{' or ',':
                    depth++;
                    break;
                case ']' or '}' when depth > 0:
                    depth--;
                    break;
                case ':' when depth == 0 && (i + 1 == s.Length || s[i + 1] is ' ' or '\t'):
                    return i;
            }
        }
        return -1;
    }

    private static bool IsSeqEntry(string s) => s == "-" || s.StartsWith("- ", StringComparison.Ordinal) || s.StartsWith("-\t", StringComparison.Ordinal);

    private static YamlNode ParseBlock(List<Line> lines, ref int pos, int indent, Dictionary<string, YamlNode> anchors)
    {
        Line first = lines[pos];
        // Node properties alone on a line: an anchor or tag before a block collection.
        string? anchor = null;
        string? tag = null;
        string t = first.Text;
        while (t.Length > 0 && t[0] is '&' or '!' && !IsSeqEntry(t) && FindMappingColon(t) is var mc && (mc < 0 || t.IndexOf(' ') < mc))
        {
            int sp = t.IndexOf(' ');
            string tok = sp < 0 ? t : t[..sp];
            if (tok[0] == '&')
            {
                anchor = tok[1..];
            }
            else
            {
                tag = tok;
            }
            t = sp < 0 ? "" : t[(sp + 1)..].TrimStart(' ');
            if (t.Length == 0)
            {
                pos++;
                if (pos < lines.Count && lines[pos].Indent >= indent)
                {
                    YamlNode inner = ParseBlock(lines, ref pos, lines[pos].Indent, anchors);
                    ApplyProps(inner, anchor, tag, anchors);
                    return inner;
                }
                YamlNode empty = new(YamlKind.Scalar, "!!null", first.No);
                ApplyProps(empty, anchor, tag, anchors);
                return empty;
            }
            lines[pos] = new Line { No = first.No, Indent = first.Indent + (first.Text.Length - t.Length), Text = t };
            first = lines[pos];
        }
        YamlNode node;
        if (IsSeqEntry(first.Text))
        {
            node = ParseSequence(lines, ref pos, first.Indent, anchors);
        }
        else if (FindMappingColon(first.Text) >= 0)
        {
            node = ParseMapping(lines, ref pos, first.Indent, anchors);
        }
        else
        {
            node = ParseInline(first.Text, first.No, anchors);
            pos++;
            if (pos < lines.Count && lines[pos].Indent > indent)
            {
                throw new YamlException($"yaml: line {lines[pos].No}: multi-line scalars are not supported");
            }
        }
        ApplyProps(node, anchor, tag, anchors);
        return node;
    }

    private static void ApplyProps(YamlNode n, string? anchor, string? tag, Dictionary<string, YamlNode> anchors)
    {
        if (tag is not null)
        {
            n.Tag = ShortTag(tag);
        }
        if (anchor is not null)
        {
            anchors[anchor] = n;
        }
    }

    private static string ShortTag(string tag) => tag switch
    {
        "!!str" or "!!map" or "!!seq" or "!!int" or "!!bool" or "!!null" or "!!float" or "!!timestamp" or "!!binary" or "!!merge" => tag,
        _ when tag.StartsWith("!<tag:yaml.org,2002:", StringComparison.Ordinal) && tag.EndsWith('>') => "!!" + tag[20..^1],
        _ => tag,
    };

    private static YamlNode ParseSequence(List<Line> lines, ref int pos, int indent, Dictionary<string, YamlNode> anchors)
    {
        var seq = new YamlNode(YamlKind.Sequence, "!!seq", lines[pos].No);
        while (pos < lines.Count && lines[pos].Indent == indent && IsSeqEntry(lines[pos].Text))
        {
            Line l = lines[pos];
            string rest = l.Text[1..];
            int skip = 1;
            while (rest.Length > 0 && rest[0] is ' ' or '\t')
            {
                rest = rest[1..];
                skip++;
            }
            if (rest.Length == 0)
            {
                pos++;
                if (pos < lines.Count && lines[pos].Indent > indent)
                {
                    seq.Content.Add(ParseBlock(lines, ref pos, lines[pos].Indent, anchors));
                }
                else
                {
                    seq.Content.Add(new YamlNode(YamlKind.Scalar, "!!null", l.No));
                }
                continue;
            }
            lines[pos] = new Line { No = l.No, Indent = indent + skip, Text = rest };
            seq.Content.Add(ParseBlock(lines, ref pos, indent + skip, anchors));
        }
        if (pos < lines.Count && lines[pos].Indent > indent)
        {
            throw new YamlException($"yaml: line {lines[pos].No}: did not find expected '-' indicator");
        }
        return seq;
    }

    private static YamlNode ParseMapping(List<Line> lines, ref int pos, int indent, Dictionary<string, YamlNode> anchors)
    {
        var map = new YamlNode(YamlKind.Mapping, "!!map", lines[pos].No);
        while (pos < lines.Count && lines[pos].Indent == indent)
        {
            Line l = lines[pos];
            int colon = FindMappingColon(l.Text);
            if (colon < 0)
            {
                throw new YamlException($"yaml: line {l.No}: could not find expected ':'");
            }
            string keyText = l.Text[..colon].TrimEnd(' ', '\t');
            YamlNode key = ParseInline(keyText, l.No, anchors);
            string rest = l.Text[(colon + 1)..].TrimStart(' ', '\t');
            map.Content.Add(key);
            if (rest.Length == 0)
            {
                pos++;
                if (pos < lines.Count && (lines[pos].Indent > indent || (lines[pos].Indent == indent && IsSeqEntry(lines[pos].Text))))
                {
                    map.Content.Add(ParseBlock(lines, ref pos, lines[pos].Indent, anchors));
                }
                else
                {
                    map.Content.Add(new YamlNode(YamlKind.Scalar, "!!null", l.No));
                }
                continue;
            }
            int col = indent + (l.Text.Length - rest.Length);
            if (rest[0] is '&' or '!' && rest.IndexOf(' ') is var sp && (sp < 0 || sp == rest.Length - 1))
            {
                // Properties alone, block value on the following lines.
                lines[pos] = new Line { No = l.No, Indent = col, Text = rest };
                int save = pos;
                pos++;
                YamlNode? inner = null;
                if (pos < lines.Count && (lines[pos].Indent > indent || (lines[pos].Indent == indent && IsSeqEntry(lines[pos].Text))))
                {
                    inner = ParseBlock(lines, ref pos, lines[pos].Indent, anchors);
                }
                inner ??= new YamlNode(YamlKind.Scalar, "!!null", lines[save].No);
                string prop = rest.TrimEnd();
                ApplyProps(inner, prop[0] == '&' ? prop[1..] : null, prop[0] == '!' ? prop : null, anchors);
                map.Content.Add(inner);
                continue;
            }
            if (IsSeqEntry(rest) || FindMappingColon(rest) >= 0)
            {
                throw new YamlException($"yaml: line {l.No}: mapping values are not allowed in this context");
            }
            map.Content.Add(ParseInline(rest, l.No, anchors));
            pos++;
            if (pos < lines.Count && lines[pos].Indent > indent)
            {
                throw new YamlException($"yaml: line {lines[pos].No}: multi-line scalars are not supported");
            }
        }
        if (pos < lines.Count && lines[pos].Indent > indent)
        {
            throw new YamlException($"yaml: line {lines[pos].No}: did not find expected key");
        }
        return map;
    }

    private static YamlNode ParseInline(string s, int line, Dictionary<string, YamlNode> anchors)
    {
        int i = 0;
        YamlNode n = ParseFlowValue(s, ref i, line, anchors, false);
        SkipSpaces(s, ref i);
        if (i != s.Length)
        {
            throw new YamlException($"yaml: line {line}: did not find expected <document start>");
        }
        return n;
    }

    private static void SkipSpaces(string s, ref int i)
    {
        while (i < s.Length && s[i] is ' ' or '\t')
        {
            i++;
        }
    }

    private static YamlNode ParseFlowValue(string s, ref int i, int line, Dictionary<string, YamlNode> anchors, bool inFlow)
    {
        SkipSpaces(s, ref i);
        string? anchor = null;
        string? tag = null;
        while (i < s.Length && s[i] is '&' or '!')
        {
            int start = i;
            while (i < s.Length && s[i] is not ' ' and not '\t' && !(inFlow && s[i] is ',' or ']' or '}'))
            {
                i++;
            }
            string tok = s[start..i];
            if (tok[0] == '&')
            {
                anchor = tok[1..];
            }
            else
            {
                tag = tok;
            }
            SkipSpaces(s, ref i);
        }
        YamlNode n;
        if (i >= s.Length || (inFlow && s[i] is ',' or ']' or '}'))
        {
            n = new YamlNode(YamlKind.Scalar, "!!null", line);
        }
        else
        {
            switch (s[i])
            {
                case '*':
                {
                    int start = ++i;
                    while (i < s.Length && s[i] is not ' ' and not '\t' and not ',' and not ']' and not '}')
                    {
                        i++;
                    }
                    string name = s[start..i];
                    if (!anchors.ContainsKey(name))
                    {
                        throw new YamlException($"yaml: unknown anchor '{name}' referenced");
                    }
                    n = new YamlNode(YamlKind.Alias, "", line);
                    break;
                }
                case '[':
                    n = ParseFlowSeq(s, ref i, line, anchors);
                    break;
                case '{':
                    n = ParseFlowMap(s, ref i, line, anchors);
                    break;
                case '"':
                    n = new YamlNode(YamlKind.Scalar, "!!str", line) { Value = DoubleQuoted(s, ref i, line) };
                    break;
                case '\'':
                    n = new YamlNode(YamlKind.Scalar, "!!str", line) { Value = SingleQuoted(s, ref i, line) };
                    break;
                case '|' or '>':
                    throw new YamlException($"yaml: line {line}: block scalars are not supported");
                case '@' or '`' or '%':
                    throw new YamlException($"yaml: line {line}: found character that cannot start any token");
                default:
                {
                    int start = i;
                    while (i < s.Length)
                    {
                        char c = s[i];
                        if (c == ':' && (i + 1 == s.Length || s[i + 1] is ' ' or '\t' || (inFlow && s[i + 1] is ',' or ']' or '}')))
                        {
                            break;
                        }
                        if (inFlow && c is ',' or ']' or '}' or '[' or '{')
                        {
                            break;
                        }
                        if (c == '#' && i > start && s[i - 1] is ' ' or '\t')
                        {
                            break;
                        }
                        i++;
                    }
                    string v = s[start..i].TrimEnd(' ', '\t');
                    n = new YamlNode(YamlKind.Scalar, Resolve(v), line) { Value = v };
                    break;
                }
            }
        }
        ApplyProps(n, anchor, tag, anchors);
        return n;
    }

    private static YamlNode ParseFlowSeq(string s, ref int i, int line, Dictionary<string, YamlNode> anchors)
    {
        var n = new YamlNode(YamlKind.Sequence, "!!seq", line);
        i++;
        while (true)
        {
            SkipSpaces(s, ref i);
            if (i >= s.Length)
            {
                throw new YamlException($"yaml: line {line}: did not find expected ',' or ']'");
            }
            if (s[i] == ']')
            {
                i++;
                return n;
            }
            n.Content.Add(ParseFlowValue(s, ref i, line, anchors, true));
            SkipSpaces(s, ref i);
            if (i < s.Length && s[i] == ':')
            {
                throw new YamlException($"yaml: line {line}: flow sequence mappings are not supported");
            }
            if (i < s.Length && s[i] == ',')
            {
                i++;
                continue;
            }
            if (i < s.Length && s[i] == ']')
            {
                i++;
                return n;
            }
            throw new YamlException($"yaml: line {line}: did not find expected ',' or ']'");
        }
    }

    private static YamlNode ParseFlowMap(string s, ref int i, int line, Dictionary<string, YamlNode> anchors)
    {
        var n = new YamlNode(YamlKind.Mapping, "!!map", line);
        i++;
        while (true)
        {
            SkipSpaces(s, ref i);
            if (i >= s.Length)
            {
                throw new YamlException($"yaml: line {line}: did not find expected ',' or '}}'");
            }
            if (s[i] == '}')
            {
                i++;
                return n;
            }
            n.Content.Add(ParseFlowValue(s, ref i, line, anchors, true));
            SkipSpaces(s, ref i);
            if (i < s.Length && s[i] == ':')
            {
                i++;
                n.Content.Add(ParseFlowValue(s, ref i, line, anchors, true));
                SkipSpaces(s, ref i);
            }
            else
            {
                n.Content.Add(new YamlNode(YamlKind.Scalar, "!!null", line));
            }
            if (i < s.Length && s[i] == ',')
            {
                i++;
                continue;
            }
            if (i < s.Length && s[i] == '}')
            {
                i++;
                return n;
            }
            throw new YamlException($"yaml: line {line}: did not find expected ',' or '}}'");
        }
    }

    private static string SingleQuoted(string s, ref int i, int line)
    {
        var sb = new StringBuilder();
        i++;
        while (i < s.Length)
        {
            if (s[i] == '\'')
            {
                if (i + 1 < s.Length && s[i + 1] == '\'')
                {
                    sb.Append('\'');
                    i += 2;
                    continue;
                }
                i++;
                return sb.ToString();
            }
            sb.Append(s[i++]);
        }
        throw new YamlException($"yaml: line {line}: found unexpected end of stream");
    }

    private static string DoubleQuoted(string s, ref int i, int line)
    {
        var sb = new StringBuilder();
        i++;
        while (i < s.Length)
        {
            char c = s[i];
            if (c == '"')
            {
                i++;
                return sb.ToString();
            }
            if (c != '\\')
            {
                sb.Append(c);
                i++;
                continue;
            }
            if (i + 1 >= s.Length)
            {
                break;
            }
            char e = s[i + 1];
            i += 2;
            int hex = 0;
            switch (e)
            {
                case '0': sb.Append('\0'); break;
                case 'a': sb.Append('\a'); break;
                case 'b': sb.Append('\b'); break;
                case 't' or '\t': sb.Append('\t'); break;
                case 'n': sb.Append('\n'); break;
                case 'v': sb.Append('\v'); break;
                case 'f': sb.Append('\f'); break;
                case 'r': sb.Append('\r'); break;
                case 'e': sb.Append('\x1b'); break;
                case ' ': sb.Append(' '); break;
                case '"': sb.Append('"'); break;
                case '/': sb.Append('/'); break;
                case '\\': sb.Append('\\'); break;
                case 'N': sb.Append((char)0x85); break;
                case '_': sb.Append((char)0xA0); break;
                case 'L': sb.Append((char)0x2028); break;
                case 'P': sb.Append((char)0x2029); break;
                case 'x': hex = 2; break;
                case 'u': hex = 4; break;
                case 'U': hex = 8; break;
                default:
                    throw new YamlException($"yaml: line {line}: found unknown escape character while parsing a quoted scalar");
            }
            if (hex > 0)
            {
                if (i + hex > s.Length || !uint.TryParse(s.AsSpan(i, hex), System.Globalization.NumberStyles.AllowHexSpecifier, null, out uint cp) ||
                    (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF)
                {
                    throw new YamlException($"yaml: line {line}: found invalid Unicode character escape code while parsing a quoted scalar");
                }
                sb.Append(char.ConvertFromUtf32((int)cp));
                i += hex;
            }
        }
        throw new YamlException($"yaml: line {line}: found unexpected end of stream");
    }

    /// <summary>The short tag yaml.v3's resolve gives a plain scalar.</summary>
    internal static string Resolve(string v)
    {
        if (v.Length == 0)
        {
            return "!!null";
        }
        switch (v)
        {
            case "true" or "True" or "TRUE" or "false" or "False" or "FALSE":
                return "!!bool";
            case "~" or "null" or "Null" or "NULL":
                return "!!null";
            case ".nan" or ".NaN" or ".NAN" or ".inf" or ".Inf" or ".INF" or "+.inf" or "+.Inf" or "+.INF" or "-.inf" or "-.Inf" or "-.INF":
                return "!!float";
            case "<<":
                return "!!merge";
        }
        char h = v[0];
        if (h == '.')
        {
            return GoText.TryParseFloat(v, out _, out _) ? "!!float" : "!!str";
        }
        if (h is not ('+' or '-') && !char.IsAsciiDigit(h))
        {
            return "!!str";
        }
        if (IsTimestamp(v))
        {
            return "!!timestamp";
        }
        string plain = v.Replace("_", "", StringComparison.Ordinal);
        if (GoText.TryParseInt(Encoding.UTF8.GetBytes(plain), 0, out _) || GoText.TryParseUint(Encoding.UTF8.GetBytes(plain), 0, out _))
        {
            return "!!int";
        }
        if (s_yamlFloat.IsMatch(plain) && GoText.TryParseFloat(plain, out _, out _))
        {
            return "!!float";
        }
        if (plain.StartsWith("0b", StringComparison.Ordinal) && (GoText.TryParseInt(Encoding.UTF8.GetBytes(plain[2..]), 2, out _) || GoText.TryParseUint(Encoding.UTF8.GetBytes(plain[2..]), 2, out _)))
        {
            return "!!int";
        }
        if (plain.StartsWith("-0b", StringComparison.Ordinal) && GoText.TryParseInt(Encoding.UTF8.GetBytes("-" + plain[3..]), 2, out _))
        {
            return "!!int";
        }
        if (plain.StartsWith("0o", StringComparison.Ordinal) && (GoText.TryParseInt(Encoding.UTF8.GetBytes(plain[2..]), 8, out _) || GoText.TryParseUint(Encoding.UTF8.GetBytes(plain[2..]), 8, out _)))
        {
            return "!!int";
        }
        if (plain.StartsWith("-0o", StringComparison.Ordinal) && GoText.TryParseInt(Encoding.UTF8.GetBytes("-" + plain[3..]), 8, out _))
        {
            return "!!int";
        }
        return "!!str";
    }

    private static readonly System.Text.RegularExpressions.Regex s_yamlFloat =
        new(@"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex s_timestamp =
        new(@"^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})(?:([Tt ])([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?)?$",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    // parseTimestamp with yaml.v3's four time.Parse layouts.
    private static bool IsTimestamp(string s)
    {
        System.Text.RegularExpressions.Match m = s_timestamp.Match(s);
        if (!m.Success)
        {
            return false;
        }
        int y = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        int mo = int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
        int d = int.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture);
        if (mo < 1 || mo > 12 || d < 1 || d > DateTime.DaysInMonth(Math.Max(y, 1), mo))
        {
            return false;
        }
        if (!m.Groups[4].Success)
        {
            return true;
        }
        bool zoned = m.Groups[8].Success;
        if (m.Groups[4].Value == " " ? zoned : !zoned)
        {
            return false;
        }
        int hh = int.Parse(m.Groups[5].Value, System.Globalization.CultureInfo.InvariantCulture);
        int mi = int.Parse(m.Groups[6].Value, System.Globalization.CultureInfo.InvariantCulture);
        int ss = int.Parse(m.Groups[7].Value, System.Globalization.CultureInfo.InvariantCulture);
        return hh < 24 && mi < 60 && ss < 60;
    }
}
