// Port of Go's text/template/parse/node.go (Go 1.27): the parse tree.

using System.Globalization;
using System.Text;

namespace Gvx.Rungvx.Tmplparse;

internal enum NodeType
{
    Text,
    Action,
    Bool,
    Chain,
    Command,
    Dot,
    Else,
    End,
    Field,
    Identifier,
    If,
    List,
    Nil,
    Number,
    Pipe,
    Range,
    String,
    Template,
    Variable,
    With,
    Comment,
    Break,
    Continue,
}

internal abstract class Node(NodeType type, int pos)
{
    public NodeType Type { get; } = type;

    public int Pos { get; } = pos;

    public abstract void WriteTo(StringBuilder sb);

    public override string ToString()
    {
        var sb = new StringBuilder();
        WriteTo(sb);
        return sb.ToString();
    }
}

internal sealed class ListNode(int pos) : Node(NodeType.List, pos)
{
    public List<Node> Nodes { get; } = [];

    public override void WriteTo(StringBuilder sb)
    {
        foreach (Node n in Nodes)
        {
            n.WriteTo(sb);
        }
    }
}

internal sealed class TextNode(int pos, string text) : Node(NodeType.Text, pos)
{
    public string Text { get; } = text;

    public override void WriteTo(StringBuilder sb) => sb.Append(Text);
}

internal sealed class CommentNode(int pos, string text) : Node(NodeType.Comment, pos)
{
    public string Text { get; } = text;

    public override void WriteTo(StringBuilder sb) => sb.Append("{{").Append(Text).Append("}}");
}

internal sealed class PipeNode(int pos, int line) : Node(NodeType.Pipe, pos)
{
    public int Line { get; } = line;

    public bool IsAssign { get; set; }

    public List<VariableNode> Decl { get; } = [];

    public List<CommandNode> Cmds { get; } = [];

    public override void WriteTo(StringBuilder sb)
    {
        if (Decl.Count > 0)
        {
            for (int i = 0; i < Decl.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(", ");
                }
                Decl[i].WriteTo(sb);
            }
            sb.Append(IsAssign ? " = " : " := ");
        }
        for (int i = 0; i < Cmds.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(" | ");
            }
            Cmds[i].WriteTo(sb);
        }
    }
}

internal sealed class ActionNode(int pos, int line, PipeNode pipe) : Node(NodeType.Action, pos)
{
    public int Line { get; } = line;

    public PipeNode Pipe { get; } = pipe;

    public override void WriteTo(StringBuilder sb)
    {
        sb.Append("{{");
        Pipe.WriteTo(sb);
        sb.Append("}}");
    }
}

internal sealed class CommandNode(int pos) : Node(NodeType.Command, pos)
{
    public List<Node> Args { get; } = [];

    public override void WriteTo(StringBuilder sb)
    {
        for (int i = 0; i < Args.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            if (Args[i] is PipeNode p)
            {
                sb.Append('(');
                p.WriteTo(sb);
                sb.Append(')');
                continue;
            }
            Args[i].WriteTo(sb);
        }
    }
}

internal sealed class IdentifierNode(int pos, string ident) : Node(NodeType.Identifier, pos)
{
    public string Ident { get; } = ident;

    public override void WriteTo(StringBuilder sb) => sb.Append(Ident);
}

internal sealed class VariableNode(int pos, string ident) : Node(NodeType.Variable, pos)
{
    public string[] Ident { get; } = ident.Split('.');

    public override void WriteTo(StringBuilder sb) => sb.AppendJoin('.', Ident);
}

internal sealed class DotNode(int pos) : Node(NodeType.Dot, pos)
{
    public override void WriteTo(StringBuilder sb) => sb.Append('.');
}

internal sealed class NilNode(int pos) : Node(NodeType.Nil, pos)
{
    public override void WriteTo(StringBuilder sb) => sb.Append("nil");
}

internal sealed class FieldNode(int pos, string ident) : Node(NodeType.Field, pos)
{
    public string[] Ident { get; } = ident[1..].Split('.');

    public override void WriteTo(StringBuilder sb)
    {
        foreach (string id in Ident)
        {
            sb.Append('.').Append(id);
        }
    }
}

internal sealed class ChainNode(int pos, Node node) : Node(NodeType.Chain, pos)
{
    public Node Node { get; } = node;

    public List<string> Field { get; } = [];

    public void Add(string field)
    {
        if (field.Length == 0 || field[0] != '.')
        {
            throw new InvalidOperationException("no dot in field");
        }
        field = field[1..];
        if (field.Length == 0)
        {
            throw new InvalidOperationException("empty field");
        }
        Field.Add(field);
    }

    public override void WriteTo(StringBuilder sb)
    {
        if (Node is PipeNode)
        {
            sb.Append('(');
            Node.WriteTo(sb);
            sb.Append(')');
        }
        else
        {
            Node.WriteTo(sb);
        }
        foreach (string f in Field)
        {
            sb.Append('.').Append(f);
        }
    }
}

internal sealed class BoolNode(int pos, bool value) : Node(NodeType.Bool, pos)
{
    public bool True { get; } = value;

    public override void WriteTo(StringBuilder sb) => sb.Append(True ? "true" : "false");
}

internal sealed class NumberNode(int pos, string text) : Node(NodeType.Number, pos)
{
    public bool IsInt;
    public bool IsUint;
    public bool IsFloat;
    public bool IsComplex;
    public long Int64;
    public ulong Uint64;
    public double Float64;
    public System.Numerics.Complex Complex128;

    public string Text { get; } = text;

    public override void WriteTo(StringBuilder sb) => sb.Append(Text);

    /// <summary>newNumber: returns null and an error text on bad syntax.</summary>
    public static NumberNode? New(int pos, string text, ItemType typ, out string? err)
    {
        err = null;
        var n = new NumberNode(pos, text);
        if (typ == ItemType.CharConstant)
        {
            if (!GoText.TryUnquoteChar(text[1..], text[0], out int r, out _, out string tail))
            {
                err = GoText.ErrSyntaxText;
                return null;
            }
            if (tail != "'")
            {
                err = "malformed character constant: " + text;
                return null;
            }
            n.Int64 = r;
            n.IsInt = true;
            n.Uint64 = (ulong)r;
            n.IsUint = true;
            n.Float64 = r;
            n.IsFloat = true;
            return n;
        }
        if (typ == ItemType.Complex)
        {
            if (!TryScanComplex(text, out System.Numerics.Complex c))
            {
                err = "expected integer";
                return null;
            }
            n.IsComplex = true;
            n.Complex128 = c;
            n.SimplifyComplex();
            return n;
        }
        if (text.Length > 0 && text[^1] == 'i')
        {
            if (GoText.TryParseFloat(text[..^1], out double f, out _))
            {
                n.IsComplex = true;
                n.Complex128 = new System.Numerics.Complex(0, f);
                n.SimplifyComplex();
                return n;
            }
        }
        bool okU = GoText.TryParseUint(text, 0, 64, out ulong u, out _);
        if (okU)
        {
            n.IsUint = true;
            n.Uint64 = u;
        }
        if (GoText.TryParseInt(Encoding.UTF8.GetBytes(text), 0, 64, out long i, out _))
        {
            n.IsInt = true;
            n.Int64 = i;
            if (i == 0)
            {
                n.IsUint = true;
                n.Uint64 = u;
            }
        }
        if (n.IsInt)
        {
            n.IsFloat = true;
            n.Float64 = n.Int64;
        }
        else if (n.IsUint)
        {
            n.IsFloat = true;
            n.Float64 = n.Uint64;
        }
        else if (GoText.TryParseFloat(text, out double f, out _))
        {
            if (text.IndexOfAny(['.', 'e', 'E', 'p', 'P']) < 0)
            {
                err = "integer overflow: " + GoText.Quote(text);
                return null;
            }
            n.IsFloat = true;
            n.Float64 = f;
            if (!n.IsInt && FloatToInt64(f) is long fi && fi == f)
            {
                n.IsInt = true;
                n.Int64 = fi;
            }
            if (!n.IsUint && FloatToUint64(f) is ulong fu && fu == f)
            {
                n.IsUint = true;
                n.Uint64 = fu;
            }
        }
        if (!n.IsInt && !n.IsUint && !n.IsFloat)
        {
            err = "illegal number syntax: " + GoText.Quote(text);
            return null;
        }
        return n;
    }

    // amd64 conversions: out-of-range values give MinInt64 and 0x8000000000000000.
    private static long FloatToInt64(double f) => double.IsNaN(f) || f >= 9.2233720368547758e18 || f < -9.2233720368547758e18 ? long.MinValue : (long)f;

    private static ulong FloatToUint64(double f)
    {
        if (double.IsNaN(f))
        {
            return 0x8000000000000000;
        }
        if (f < 9.2233720368547758e18)
        {
            return unchecked((ulong)FloatToInt64(f));
        }
        if (f < 1.8446744073709552e19)
        {
            return unchecked((ulong)FloatToInt64(f - 9.2233720368547758e18)) ^ 0x8000000000000000;
        }
        return 0x8000000000000000;
    }

    private void SimplifyComplex()
    {
        IsFloat = Complex128.Imaginary == 0;
        if (IsFloat)
        {
            Float64 = Complex128.Real;
            IsInt = FloatToInt64(Float64) == Float64;
            if (IsInt)
            {
                Int64 = FloatToInt64(Float64);
            }
            IsUint = FloatToUint64(Float64) == Float64;
            if (IsUint)
            {
                Uint64 = FloatToUint64(Float64);
            }
        }
    }

    // fmt.Sscan of a complex: "(re+imi)" or "re+imi".
    private static bool TryScanComplex(string text, out System.Numerics.Complex c)
    {
        c = default;
        string s = text;
        if (s.StartsWith('(') && s.EndsWith(')'))
        {
            s = s[1..^1];
        }
        if (!s.EndsWith('i'))
        {
            return false;
        }
        int split = -1;
        for (int i = s.Length - 2; i > 0; i--)
        {
            if ((s[i] == '+' || s[i] == '-') && s[i - 1] != 'e' && s[i - 1] != 'E' && s[i - 1] != 'p' && s[i - 1] != 'P')
            {
                split = i;
                break;
            }
        }
        if (split < 0)
        {
            return false;
        }
        if (!GoText.TryParseFloat(s[..split], out double re, out _) || !GoText.TryParseFloat(s[split..^1], out double im, out _))
        {
            return false;
        }
        c = new System.Numerics.Complex(re, im);
        return true;
    }
}

internal sealed class StringNode(int pos, string quoted, string text) : Node(NodeType.String, pos)
{
    public string Quoted { get; } = quoted;

    public string Text { get; } = text;

    public override void WriteTo(StringBuilder sb) => sb.Append(Quoted);
}

internal sealed class EndNode(int pos) : Node(NodeType.End, pos)
{
    public override void WriteTo(StringBuilder sb) => sb.Append("{{end}}");
}

internal sealed class ElseNode(int pos, int line) : Node(NodeType.Else, pos)
{
    public int Line { get; } = line;

    public override void WriteTo(StringBuilder sb) => sb.Append("{{else}}");
}

internal class BranchNode(NodeType type, int pos, int line, PipeNode pipe, ListNode list, ListNode? elseList) : Node(type, pos)
{
    public int Line { get; } = line;

    public PipeNode Pipe { get; } = pipe;

    public ListNode List { get; } = list;

    public ListNode? ElseList { get; } = elseList;

    public override void WriteTo(StringBuilder sb)
    {
        string name = Type switch
        {
            NodeType.If => "if",
            NodeType.Range => "range",
            NodeType.With => "with",
            _ => throw new InvalidOperationException("unknown branch type"),
        };
        sb.Append("{{").Append(name).Append(' ');
        Pipe.WriteTo(sb);
        sb.Append("}}");
        List.WriteTo(sb);
        if (ElseList is not null)
        {
            sb.Append("{{else}}");
            ElseList.WriteTo(sb);
        }
        sb.Append("{{end}}");
    }
}

internal sealed class IfNode(int pos, int line, PipeNode pipe, ListNode list, ListNode? elseList)
    : BranchNode(NodeType.If, pos, line, pipe, list, elseList);

internal sealed class RangeNode(int pos, int line, PipeNode pipe, ListNode list, ListNode? elseList)
    : BranchNode(NodeType.Range, pos, line, pipe, list, elseList);

internal sealed class WithNode(int pos, int line, PipeNode pipe, ListNode list, ListNode? elseList)
    : BranchNode(NodeType.With, pos, line, pipe, list, elseList);

internal sealed class BreakNode(int pos, int line) : Node(NodeType.Break, pos)
{
    public int Line { get; } = line;

    public override void WriteTo(StringBuilder sb) => sb.Append("{{break}}");
}

internal sealed class ContinueNode(int pos, int line) : Node(NodeType.Continue, pos)
{
    public int Line { get; } = line;

    public override void WriteTo(StringBuilder sb) => sb.Append("{{continue}}");
}

internal sealed class TemplateNode(int pos, int line, string name, PipeNode? pipe) : Node(NodeType.Template, pos)
{
    public int Line { get; } = line;

    public string Name { get; } = name;

    public PipeNode? Pipe { get; } = pipe;

    public override void WriteTo(StringBuilder sb)
    {
        sb.Append("{{template ").Append(GoText.Quote(Name));
        if (Pipe is not null)
        {
            sb.Append(' ');
            Pipe.WriteTo(sb);
        }
        sb.Append("}}");
    }
}

/// <summary>Format helpers shared by the parser.</summary>
internal static class NodeText
{
    public static string Itoa(long v) => v.ToString(CultureInfo.InvariantCulture);
}
