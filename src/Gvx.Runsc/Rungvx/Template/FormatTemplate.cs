// Port of pkg/rungvx/template_eval.go: evaluates parsed Go template syntax
// over template values (TV) instead of reflect.Values.

using System.Collections;
using System.Numerics;
using System.Text;
using Gvx.Rungvx.Tmplparse;
using Gvx.Specs;
using Gvx.Time;

namespace Gvx.Rungvx.Template;

/// <summary>A template evaluation error with Go's text.</summary>
internal sealed class TemplateExecException(string message) : Exception(message);

/// <summary>formatTemplate: a parsed --format template.</summary>
internal sealed class FormatTemplate
{
    private const int MaxTemplateDepth = 1000;

    private static readonly HashSet<string> s_builtins =
    [
        "json", "lower", "upper", "join", "split", "truncate", "and", "or", "not", "len", "index", "slice",
        "eq", "ne", "lt", "le", "gt", "ge", "print", "printf", "println", "html", "js", "urlquery",
    ];

    private readonly Tree _tree;
    private readonly Dictionary<string, Tree> _trees;

    private FormatTemplate(Tree tree, Dictionary<string, Tree> trees)
    {
        _tree = tree;
        _trees = trees;
    }

    /// <summary>parseFormatTemplate: returns null and Go's error text on failure.</summary>
    public static FormatTemplate? Parse(string spec, out string? err)
    {
        Dictionary<string, Tree>? trees = Tree.Parse("format", spec, "{{", "}}", s_builtins, out err);
        if (trees is null)
        {
            return null;
        }
        if (!trees.TryGetValue("format", out Tree? tree) || tree.Root is null)
        {
            err = "empty template";
            return null;
        }
        return new FormatTemplate(tree, trees);
    }

    /// <summary>Execute: writes the template applied to data. Throws TemplateExecException.</summary>
    public void Execute(StringBuilder w, TV data)
    {
        var st = new EvalState(this, w, [new TemplateVar("$", data)], 0);
        try
        {
            st.Walk(data, _tree.Root!);
        }
        catch (RangeControl)
        {
            throw new TemplateExecException("break or continue outside range");
        }
    }

    private sealed class RangeControl(bool isBreak) : Exception(isBreak ? "break" : "continue")
    {
        public bool IsBreak { get; } = isBreak;
    }

    private struct TemplateVar(string name, TV value)
    {
        public string Name = name;
        public TV Value = value;
    }

    private sealed class EvalState(FormatTemplate tmpl, StringBuilder wr, List<TemplateVar> vars, int depth)
    {
        private static TemplateExecException Err(string msg) => new(msg);

        private int Mark() => vars.Count;

        private void Pop(int mark) => vars.RemoveRange(mark, vars.Count - mark);

        private void Push(string name, TV value) => vars.Add(new TemplateVar(name, value));

        private void SetVar(string name, TV value)
        {
            for (int i = vars.Count - 1; i >= 0; i--)
            {
                if (vars[i].Name == name)
                {
                    vars[i] = new TemplateVar(name, value);
                    return;
                }
            }
            Push(name, value);
        }

        private void SetTopVar(int n, TV value)
        {
            TemplateVar v = vars[^n];
            vars[^n] = new TemplateVar(v.Name, value);
        }

        private TV VarValue(string name)
        {
            for (int i = vars.Count - 1; i >= 0; i--)
            {
                if (vars[i].Name == name)
                {
                    return vars[i].Value;
                }
            }
            throw Err("undefined variable: " + name);
        }

        public void Walk(TV dot, Node node)
        {
            switch (node)
            {
                case ListNode l:
                    foreach (Node child in l.Nodes)
                    {
                        Walk(dot, child);
                    }
                    return;
                case TextNode t:
                    wr.Append(t.Text);
                    return;
                case CommentNode:
                    return;
                case ActionNode a:
                {
                    TV val = EvalPipeline(dot, a.Pipe);
                    if (a.Pipe.Decl.Count == 0)
                    {
                        PrintValue(val);
                    }
                    return;
                }
                case IfNode n:
                    WalkIfOrWith(false, dot, n.Pipe, n.List, n.ElseList);
                    return;
                case WithNode n:
                    WalkIfOrWith(true, dot, n.Pipe, n.List, n.ElseList);
                    return;
                case RangeNode r:
                    WalkRange(dot, r);
                    return;
                case TemplateNode t:
                    WalkTemplate(dot, t);
                    return;
                case BreakNode:
                    throw new RangeControl(true);
                case ContinueNode:
                    throw new RangeControl(false);
                default:
                    throw Err($"unsupported template node {node.GetType().Name}");
            }
        }

        private void WalkTemplate(TV dot, TemplateNode t)
        {
            if (!tmpl._trees.TryGetValue(t.Name, out Tree? sub) || sub.Root is null)
            {
                throw Err($"template {GoText.Quote(t.Name)} not defined");
            }
            if (depth >= MaxTemplateDepth)
            {
                throw Err($"exceeded maximum template depth ({MaxTemplateDepth})");
            }
            TV dotVal = EvalPipeline(dot, t.Pipe);
            var child = new EvalState(tmpl, wr, [new TemplateVar("$", dotVal)], depth + 1);
            child.Walk(dotVal, sub.Root);
        }

        private void WalkIfOrWith(bool isWith, TV dot, PipeNode pipe, ListNode list, ListNode? elseList)
        {
            int mark = Mark();
            try
            {
                TV val = EvalPipeline(dot, pipe);
                if (IsTruthy(val))
                {
                    Walk(isWith ? val : dot, list);
                    return;
                }
                if (elseList is not null)
                {
                    Walk(dot, elseList);
                }
            }
            finally
            {
                Pop(mark);
            }
        }

        // Returns true to stop the range.
        private bool OneIteration(RangeNode r, TV index, TV elem)
        {
            if (r.Pipe.Decl.Count > 0)
            {
                if (r.Pipe.IsAssign)
                {
                    if (r.Pipe.Decl.Count > 1)
                    {
                        SetVar(r.Pipe.Decl[0].Ident[0], index);
                    }
                    SetVar(r.Pipe.Decl[^1].Ident[0], elem);
                }
                else
                {
                    if (r.Pipe.Decl.Count > 1)
                    {
                        SetTopVar(2, index);
                    }
                    SetTopVar(1, elem);
                }
            }
            int iterMark = Mark();
            try
            {
                Walk(elem, r.List);
                return false;
            }
            catch (RangeControl c)
            {
                return c.IsBreak;
            }
            finally
            {
                Pop(iterMark);
            }
        }

        private void WalkRange(TV dot, RangeNode r)
        {
            int mark = Mark();
            try
            {
                TV val = EvalPipeline(dot, r.Pipe);
                (val, bool isNil) = Indirect(val);
                if (isNil || !val.IsValid)
                {
                    if (r.ElseList is not null)
                    {
                        Walk(dot, r.ElseList);
                    }
                    return;
                }
                switch (val.Kind)
                {
                    case GoKind.Slice:
                    case GoKind.Bytes:
                    case GoKind.ByteArray:
                    {
                        int n = val.Len();
                        if (n == 0)
                        {
                            break;
                        }
                        for (int i = 0; i < n; i++)
                        {
                            if (OneIteration(r, TV.Int(i), Index(val, i)))
                            {
                                return;
                            }
                        }
                        return;
                    }
                    case GoKind.Map:
                    {
                        if (val.Len() == 0)
                        {
                            break;
                        }
                        var m = (IDictionary)val.V!;
                        GoType elem = ((GoMap)val.T!).Elem;
                        var keys = new List<string>();
                        foreach (object k in m.Keys)
                        {
                            keys.Add((string)k);
                        }
                        keys.Sort(GoText.CompareUtf8);
                        foreach (string k in keys)
                        {
                            if (OneIteration(r, TV.Str(k), new TV(elem, m[k])))
                            {
                                return;
                            }
                        }
                        return;
                    }
                    case GoKind.Int:
                    {
                        if (r.Pipe.Decl.Count > 1)
                        {
                            throw Err($"can't use two variables to range over {val.T!.Name}");
                        }
                        long n = val.AsInt();
                        if (n <= 0)
                        {
                            break;
                        }
                        for (long i = 0; i < n; i++)
                        {
                            var v = new TV(val.T, ((GoScalar)val.T!).FromInt(i));
                            if (OneIteration(r, v, v))
                            {
                                return;
                            }
                        }
                        return;
                    }
                    case GoKind.Uint:
                    {
                        if (r.Pipe.Decl.Count > 1)
                        {
                            throw Err($"can't use two variables to range over {val.T!.Name}");
                        }
                        ulong n = val.AsUint();
                        if (n == 0)
                        {
                            break;
                        }
                        for (ulong i = 0; i < n; i++)
                        {
                            var v = new TV(val.T, ((GoScalar)val.T!).FromInt((long)i));
                            if (OneIteration(r, v, v))
                            {
                                return;
                            }
                        }
                        return;
                    }
                    default:
                        throw Err($"range can't iterate over {DisplayValue(val)}");
                }
                if (r.ElseList is not null)
                {
                    Walk(dot, r.ElseList);
                }
            }
            finally
            {
                Pop(mark);
            }
        }

        // Go formats val.Type() with %v; a reflect.Type prints its name.
        private static string DisplayValue(TV v) => v.T!.Name;

        private TV EvalPipeline(TV dot, PipeNode? pipe)
        {
            if (pipe is null)
            {
                return TV.Invalid;
            }
            TV val = TV.Invalid;
            for (int i = 0; i < pipe.Cmds.Count; i++)
            {
                val = EvalCommand(dot, pipe.Cmds[i], i > 0, val);
                if (val.IsValid && val.Kind == GoKind.Any)
                {
                    val = TV.FromAny(val.V);
                }
            }
            foreach (VariableNode variable in pipe.Decl)
            {
                if (pipe.IsAssign)
                {
                    SetVar(variable.Ident[0], val);
                }
                else
                {
                    Push(variable.Ident[0], val);
                }
            }
            return val;
        }

        private TV EvalCommand(TV dot, CommandNode cmd, bool hasFinal, TV final)
        {
            if (cmd.Args.Count == 0)
            {
                throw Err("empty command");
            }
            Node first = cmd.Args[0];
            List<Node> rest = cmd.Args.GetRange(1, cmd.Args.Count - 1);
            switch (first)
            {
                case IdentifierNode n:
                    return EvalBuiltin(dot, n.Ident, rest, hasFinal, final);
                case FieldNode n:
                    return EvalFieldChain(dot, n.Ident, rest, hasFinal, final, null);
                case ChainNode n:
                {
                    TV b = EvalArg(dot, n.Node);
                    return EvalFieldChain(dot, [.. n.Field], rest, hasFinal, final, b);
                }
                case VariableNode n:
                    return EvalVariableNode(dot, n, rest, hasFinal, final);
                case PipeNode n:
                    if (cmd.Args.Count > 1 || hasFinal)
                    {
                        throw Err("parenthesized pipeline cannot take arguments");
                    }
                    return EvalPipeline(dot, n);
                case NilNode:
                    throw Err("nil is not a command");
                default:
                    if (cmd.Args.Count > 1 || hasFinal)
                    {
                        throw Err($"cannot give argument to non-function {first}");
                    }
                    return EvalArg(dot, first);
            }
        }

        private TV EvalArg(TV dot, Node arg)
        {
            switch (arg)
            {
                case DotNode:
                    return dot;
                case NilNode:
                    return TV.Invalid;
                case BoolNode b:
                    return TV.Bool(b.True);
                case StringNode s:
                    return TV.Str(s.Text);
                case NumberNode n:
                    return EvalNumber(n);
                case FieldNode f:
                    return EvalFieldChain(dot, f.Ident, [], false, TV.Invalid, null);
                case ChainNode c:
                {
                    TV b = EvalArg(dot, c.Node);
                    return EvalFieldChain(dot, [.. c.Field], [], false, TV.Invalid, b);
                }
                case VariableNode v:
                    return EvalVariableNode(dot, v, [], false, TV.Invalid);
                case PipeNode p:
                    return EvalPipeline(dot, p);
                case IdentifierNode i:
                    return EvalBuiltin(dot, i.Ident, [], false, TV.Invalid);
                default:
                    throw Err($"unsupported argument {arg.GetType().Name}");
            }
        }

        private static bool IsHexInt(string s) => s.Length > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && s.IndexOfAny(['p', 'P']) < 0;

        private static bool IsRuneInt(string s) => s.Length > 0 && s[0] == '\'';

        private static TV EvalNumber(NumberNode n)
        {
            if (n.IsComplex)
            {
                return new TV(TV.Complex128Type, n.Complex128);
            }
            if (n.IsFloat && !IsHexInt(n.Text) && !IsRuneInt(n.Text) && n.Text.IndexOfAny(['.', 'e', 'E', 'p', 'P']) >= 0)
            {
                return new TV(TV.Float64Type, n.Float64);
            }
            if (n.IsInt)
            {
                return TV.Int(n.Int64);
            }
            if (n.IsUint)
            {
                return new TV(TV.Uint64Type, n.Uint64);
            }
            throw Err($"invalid number {GoText.Quote(n.Text)}");
        }

        private TV EvalVariableNode(TV dot, VariableNode n, List<Node> argNodes, bool hasFinal, TV final)
        {
            TV val = VarValue(n.Ident[0]);
            if (n.Ident.Length == 1)
            {
                if (argNodes.Count > 0 || hasFinal)
                {
                    throw Err($"variable {n} cannot take arguments");
                }
                return val;
            }
            return EvalFieldChain(dot, n.Ident[1..], argNodes, hasFinal, final, val);
        }

        private TV EvalFieldChain(TV dot, string[] ident, List<Node> argNodes, bool hasFinal, TV final, TV? explicitBase)
        {
            TV cur = explicitBase ?? dot;
            for (int i = 0; i < ident.Length; i++)
            {
                bool isLast = i == ident.Length - 1;
                cur = EvalField(dot, cur, ident[i], isLast ? argNodes : [], isLast && hasFinal, final);
            }
            return cur;
        }

        private TV EvalField(TV dot, TV receiver, string fieldName, List<Node> argNodes, bool hasFinal, TV final)
        {
            if (!receiver.IsValid)
            {
                throw Err($"nil data; no entry for key {GoText.Quote(fieldName)}");
            }
            (TV val, bool isNil) = Indirect(receiver);
            if (isNil)
            {
                throw Err($"nil pointer evaluating {receiver.T!.Name}.{fieldName}");
            }
            if (val.Kind == GoKind.Time)
            {
                TV? res = EvalTimeMethod(dot, (GoTime)val.V!, fieldName, argNodes, hasFinal, final);
                if (res is { } r)
                {
                    return r;
                }
            }
            if (argNodes.Count > 0 || hasFinal)
            {
                throw Err($"{fieldName} is not a method but has arguments");
            }
            switch (val.Kind)
            {
                case GoKind.Struct:
                {
                    if (FindField((GoStructType)val.T!, val.V!, fieldName) is { } f)
                    {
                        return f;
                    }
                    throw Err($"can't evaluate field {fieldName} in type {val.T!.Name}");
                }
                case GoKind.Map:
                {
                    var m = (IDictionary?)val.V;
                    if (m is null || !m.Contains(fieldName))
                    {
                        throw Err($"map has no entry for key {GoText.Quote(fieldName)}");
                    }
                    return new TV(((GoMap)val.T!).Elem, m[fieldName]);
                }
                default:
                    throw Err($"can't evaluate field {fieldName} in type {val.T!.Name}");
            }
        }

        // reflect.Type.FieldByName, with fields promoted from embedded structs.
        private static TV? FindField(GoStructType st, object v, string name)
        {
            foreach (GoField f in st.Fields)
            {
                if (f.GoName == name)
                {
                    return new TV(f.Type, f.Get(v));
                }
            }
            foreach (GoField f in st.Fields)
            {
                if (f.Embedded && f.Type is GoStructType inner && f.Get(v) is { } iv)
                {
                    if (FindField(inner, iv, name) is { } r)
                    {
                        return r;
                    }
                }
            }
            return null;
        }

        private TV? EvalTimeMethod(TV dot, GoTime ts, string method, List<Node> argNodes, bool hasFinal, TV final)
        {
            List<TV> CollectArgs()
            {
                var args = new List<TV>(argNodes.Count + 1);
                foreach (Node an in argNodes)
                {
                    args.Add(EvalArg(dot, an));
                }
                if (hasFinal)
                {
                    args.Add(final);
                }
                return args;
            }
            void NoArgs(string name)
            {
                if (argNodes.Count > 0 || hasFinal)
                {
                    throw Err($"wrong number of args for {name}: want 0");
                }
            }
            switch (method)
            {
                case "Format":
                {
                    string layout = RequireOneString("Format", CollectArgs());
                    return TV.Str(GoTimeLayout.Format(ts, layout));
                }
                case "UTC":
                    NoArgs("UTC");
                    return new TV(TV.TimeType, ts.UTC());
                case "Local":
                    NoArgs("Local");
                    return new TV(TV.TimeType, ts.Local());
                case "Unix":
                    NoArgs("Unix");
                    return new TV(TV.Int64Type, ts.Unix());
                case "UnixMilli":
                    NoArgs("UnixMilli");
                    return new TV(TV.Int64Type, (ts.Unix() * 1000) + (ts.Nanosecond() / 1_000_000));
                case "UnixNano":
                    NoArgs("UnixNano");
                    return new TV(TV.Int64Type, ts.UnixNano());
                case "IsZero":
                    NoArgs("IsZero");
                    return TV.Bool(ts.IsZero());
                case "String":
                    NoArgs("String");
                    return TV.Str(ts.GoString());
                default:
                    return null;
            }
        }

        /// <summary>indirectValue: follows pointers and interfaces. isNil reports a nil one.</summary>
        public static (TV Val, bool IsNil) Indirect(TV v)
        {
            while (v.IsValid && v.Kind is GoKind.Ptr or GoKind.Any)
            {
                if (v.V is null)
                {
                    return (v, true);
                }
                v = v.Kind == GoKind.Ptr ? new TV(((GoPtr)v.T!).Elem, v.V) : TV.FromAny(v.V);
            }
            return (v, !v.IsValid);
        }

        private static TV IndirectInterface(TV v) => v.IsValid && v.Kind == GoKind.Any ? TV.FromAny(v.V) : v;

        private void PrintValue(TV v)
        {
            if (!v.IsValid)
            {
                wr.Append("<no value>");
                return;
            }
            if (v.Kind == GoKind.Ptr)
            {
                // fmt prints a nil pointer as <nil>.
                if (v.V is null)
                {
                    wr.Append("<nil>");
                    return;
                }
                v = Indirect(v).Val;
            }
            wr.Append(GoFmt.Sprint([v]));
        }

        private static List<TV> PrintableArgs(List<TV> vals)
        {
            var outv = new List<TV>(vals.Count);
            foreach (TV v in vals)
            {
                if (!v.IsValid)
                {
                    outv.Add(v);
                    continue;
                }
                outv.Add(v.Kind == GoKind.Ptr ? (Indirect(v) is (var d, false) ? d : TV.Invalid) : v);
            }
            return outv;
        }

        private static string EvalEscaperInput(List<TV> args)
        {
            if (args.Count == 1 && args[0].IsValid && args[0].Kind == GoKind.String)
            {
                return args[0].AsString();
            }
            return GoFmt.Sprint(args);
        }

        private TV EvalBuiltin(TV dot, string name, List<Node> argNodes, bool hasFinal, TV final)
        {
            if (name is "and" or "or")
            {
                int total = argNodes.Count + (hasFinal ? 1 : 0);
                if (total == 0)
                {
                    throw Err($"wrong number of args for {name}: want at least 1 got 0");
                }
                TV last = TV.Invalid;
                for (int i = 0; i < total; i++)
                {
                    TV cur = i < argNodes.Count ? EvalArg(dot, argNodes[i]) : final;
                    last = cur;
                    bool truth = IsTruthy(cur);
                    if (name == "and" && !truth)
                    {
                        return cur;
                    }
                    if (name == "or" && truth)
                    {
                        return cur;
                    }
                }
                return last;
            }
            var args = new List<TV>(argNodes.Count + 1);
            foreach (Node an in argNodes)
            {
                args.Add(EvalArg(dot, an));
            }
            if (hasFinal)
            {
                args.Add(final);
            }
            switch (name)
            {
                case "json":
                    if (args.Count != 1)
                    {
                        throw Err($"wrong number of args for json: want 1 got {args.Count}");
                    }
                    return TV.Str(JsonEncode(args[0]));
                case "lower":
                    return TV.Str(RequireOneString("lower", args).ToLowerInvariant());
                case "upper":
                    return TV.Str(RequireOneString("upper", args).ToUpperInvariant());
                case "join":
                {
                    if (args.Count != 2)
                    {
                        throw Err($"wrong number of args for join: want 2 got {args.Count}");
                    }
                    List<string> elems = RequireStringSlice("join", args[0]);
                    string sep = RequireString("join", args[1]);
                    return TV.Str(string.Join(sep, elems));
                }
                case "split":
                {
                    if (args.Count != 2)
                    {
                        throw Err($"wrong number of args for split: want 2 got {args.Count}");
                    }
                    string str = RequireString("split", args[0]);
                    string sep = RequireString("split", args[1]);
                    return new TV(TV.StringSliceType, GoSplit(str, sep));
                }
                case "truncate":
                {
                    if (args.Count != 2)
                    {
                        throw Err($"wrong number of args for truncate: want 2 got {args.Count}");
                    }
                    string str = RequireString("truncate", args[0]);
                    long maxLen = RequireInt("truncate", args[1]);
                    if (maxLen <= 0)
                    {
                        return TV.Str("");
                    }
                    var runes = str.EnumerateRunes().ToList();
                    if (runes.Count <= maxLen)
                    {
                        return TV.Str(str);
                    }
                    var sb = new StringBuilder();
                    for (int i = 0; i < maxLen; i++)
                    {
                        sb.Append(runes[i].ToString());
                    }
                    return TV.Str(sb.ToString());
                }
                case "not":
                    if (args.Count != 1)
                    {
                        throw Err($"wrong number of args for not: want 1 got {args.Count}");
                    }
                    return TV.Bool(!IsTruthy(args[0]));
                case "len":
                    if (args.Count != 1)
                    {
                        throw Err($"wrong number of args for len: want 1 got {args.Count}");
                    }
                    return EvalLen(args[0]);
                case "index":
                    if (args.Count < 1)
                    {
                        throw Err("wrong number of args for index: want at least 1 got 0");
                    }
                    return EvalIndex(args[0], args.GetRange(1, args.Count - 1));
                case "slice":
                    if (args.Count is < 1 or > 4)
                    {
                        throw Err($"wrong number of args for slice: got {args.Count}");
                    }
                    return EvalSlice(args[0], args.GetRange(1, args.Count - 1));
                case "eq":
                    if (args.Count < 2)
                    {
                        throw Err($"wrong number of args for eq: want at least 2 got {args.Count}");
                    }
                    for (int i = 1; i < args.Count; i++)
                    {
                        if (ValuesEqual(args[0], args[i]))
                        {
                            return TV.Bool(true);
                        }
                    }
                    return TV.Bool(false);
                case "ne":
                    if (args.Count != 2)
                    {
                        throw Err($"wrong number of args for ne: want 2 got {args.Count}");
                    }
                    return TV.Bool(!ValuesEqual(args[0], args[1]));
                case "lt" or "le" or "gt" or "ge":
                    if (args.Count != 2)
                    {
                        throw Err($"wrong number of args for {name}: want 2 got {args.Count}");
                    }
                    return TV.Bool(OrderedComparison(name, args[0], args[1]));
                case "print":
                    return TV.Str(GoFmt.Sprint(args));
                case "println":
                    return TV.Str(GoFmt.Sprintln(args));
                case "printf":
                {
                    if (args.Count < 1)
                    {
                        throw Err("wrong number of args for printf: want at least 1 got 0");
                    }
                    string format = RequireString("printf", args[0]);
                    return TV.Str(GoFmt.Sprintf(format, args.GetRange(1, args.Count - 1)));
                }
                case "html":
                    return TV.Str(HtmlEscape(EvalEscaperInput(PrintableArgs(args))));
                case "js":
                    return TV.Str(JsEscape(EvalEscaperInput(PrintableArgs(args))));
                case "urlquery":
                    return TV.Str(Gvx.Oci.GoUrl.QueryEscape(EvalEscaperInput(PrintableArgs(args))));
                default:
                    throw Err($"function {GoText.Quote(name)} not defined");
            }
        }

        private static List<string> GoSplit(string s, string sep)
        {
            if (sep.Length == 0)
            {
                return [.. s.EnumerateRunes().Select(r => r.ToString())];
            }
            return [.. s.Split(sep)];
        }

        private static string JsonEncode(TV v)
        {
            var w = new System.Buffers.ArrayBufferWriter<byte>();
            if (!v.IsValid)
            {
                return "null";
            }
            if (v.Kind == GoKind.Complex)
            {
                throw Err("json: unsupported type: complex128");
            }
            if (v.Kind == GoKind.Float)
            {
                double d = v.AsFloat();
                if (double.IsNaN(d) || double.IsInfinity(d))
                {
                    throw Err("json: unsupported value: " + GoText.FormatFloat(d, 'g', 64));
                }
                SpecJson.WriteValue(w, d, GoAnyType.Instance);
            }
            else
            {
                SpecJson.WriteValue(w, v.V, v.T!);
            }
            return Rungvx.JsonNoHtmlEscape(w.WrittenSpan);
        }

        private static string HtmlEscape(string s) =>
            s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal)
                .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
                .Replace("\"", "&#34;", StringComparison.Ordinal);

        private static string JsEscape(string s)
        {
            var b = new StringBuilder(s.Length);
            foreach (Rune r in s.EnumerateRunes())
            {
                switch (r.Value)
                {
                    case '\\':
                        b.Append(@"\\");
                        break;
                    case '\'':
                        b.Append(@"\'");
                        break;
                    case '"':
                        b.Append("\\\"");
                        break;
                    case '<':
                        b.Append(@"\u003C");
                        break;
                    case '>':
                        b.Append(@"\u003E");
                        break;
                    case '&':
                        b.Append(@"\u0026");
                        break;
                    case '=':
                        b.Append(@"\u003D");
                        break;
                    default:
                        if (r.Value < 0x20 || r.Value == 0x7f)
                        {
                            b.Append(@"\u").Append(r.Value.ToString("X4", System.Globalization.CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            b.Append(r.ToString());
                        }
                        break;
                }
            }
            return b.ToString();
        }

        private static string RequireOneString(string fn, List<TV> args)
        {
            if (args.Count != 1)
            {
                throw Err($"wrong number of args for {fn}: want 1 got {args.Count}");
            }
            return RequireString(fn, args[0]);
        }

        private static string RequireString(string fn, TV v)
        {
            (v, bool isNil) = Indirect(v);
            if (isNil || v.Kind != GoKind.String)
            {
                throw Err($"{fn} expects a string argument");
            }
            return v.AsString();
        }

        private static List<string> RequireStringSlice(string fn, TV v)
        {
            (v, bool isNil) = Indirect(v);
            if (isNil)
            {
                return [];
            }
            if (v.Kind != GoKind.Slice || ((GoSlice)v.T!).Elem.Kind != GoKind.String)
            {
                throw Err($"{fn} expects a []string argument");
            }
            var l = (IList?)v.V;
            var outv = new List<string>();
            if (l is not null)
            {
                foreach (object? o in l)
                {
                    outv.Add((string)o!);
                }
            }
            return outv;
        }

        private static long RequireInt(string fn, TV v)
        {
            v = IndirectInterface(v);
            if (!v.IsValid)
            {
                throw Err($"{fn} expects an integer argument");
            }
            switch (v.Kind)
            {
                case GoKind.Int:
                    return v.AsInt();
                case GoKind.Uint:
                {
                    ulong u = v.AsUint();
                    if (u > long.MaxValue)
                    {
                        throw Err($"{fn} integer argument overflows int: {u}");
                    }
                    return (long)u;
                }
                default:
                    throw Err($"{fn} expects an integer argument, got {v.T!.Name}");
            }
        }

        private static TV EvalLen(TV v)
        {
            (v, bool isNil) = Indirect(v);
            if (isNil || !v.IsValid)
            {
                throw Err("len of nil pointer");
            }
            if (v.Kind is GoKind.Slice or GoKind.Map or GoKind.String or GoKind.Bytes or GoKind.Raw or GoKind.ByteArray)
            {
                return TV.Int(v.Len());
            }
            throw Err($"len of type {v.T!.Name}");
        }

        private static TV Index(TV v, long i)
        {
            switch (v.Kind)
            {
                case GoKind.Slice:
                    return new TV(((GoSlice)v.T!).Elem, ((IList)v.V!)[(int)i]);
                case GoKind.String:
                    return new TV(new GoScalar(GoKind.Uint, "uint8", typeof(byte), 8), Encoding.UTF8.GetBytes(v.AsString())[i]);
                default:
                {
                    byte[] b = (byte[]?)v.V ?? new byte[16];
                    return new TV(new GoScalar(GoKind.Uint, "uint8", typeof(byte), 8), b[i]);
                }
            }
        }

        private static TV EvalIndex(TV item, List<TV> indices)
        {
            TV cur = IndirectInterface(item);
            if (!cur.IsValid)
            {
                throw Err("index of untyped nil");
            }
            foreach (TV idx in indices)
            {
                (cur, bool isNil) = Indirect(cur);
                if (isNil || !cur.IsValid)
                {
                    throw Err("index of nil pointer");
                }
                switch (cur.Kind)
                {
                    case GoKind.Slice:
                    case GoKind.String:
                    case GoKind.Bytes:
                    case GoKind.ByteArray:
                    {
                        long n = RequireInt("index", idx);
                        if (n < 0 || n >= cur.Len())
                        {
                            throw Err($"index out of range: {n}");
                        }
                        cur = Index(cur, n);
                        break;
                    }
                    case GoKind.Map:
                    {
                        TV key = IndirectInterface(idx);
                        if (!key.IsValid)
                        {
                            throw Err("cannot assign nil to type string");
                        }
                        if (key.Kind != GoKind.String)
                        {
                            throw Err($"value has type {key.T!.Name}; should be string");
                        }
                        var m = (IDictionary?)cur.V;
                        GoType elem = ((GoMap)cur.T!).Elem;
                        cur = m is not null && m.Contains(key.AsString()) ? new TV(elem, m[key.AsString()]) : new TV(elem, TV.Zero(elem));
                        break;
                    }
                    default:
                        throw Err($"can't index item of type {cur.T!.Name}");
                }
            }
            return cur;
        }

        private static TV EvalSlice(TV item, List<TV> bounds)
        {
            (TV v, bool isNil) = Indirect(item);
            if (isNil || !v.IsValid)
            {
                throw Err("slice of nil pointer");
            }
            int maxCap;
            switch (v.Kind)
            {
                case GoKind.Slice:
                case GoKind.Bytes:
                    maxCap = v.Len();
                    break;
                case GoKind.String:
                    if (bounds.Count == 3)
                    {
                        throw Err("cannot 3-index slice a string");
                    }
                    maxCap = v.Len();
                    break;
                default:
                    throw Err($"can't slice item of type {v.T!.Name}");
            }
            long[] idx = [0, v.Len(), maxCap];
            for (int i = 0; i < bounds.Count; i++)
            {
                idx[i] = RequireInt("slice", bounds[i]);
            }
            if (bounds.Count == 3)
            {
                if (idx[0] < 0 || idx[0] > idx[1] || idx[1] > idx[2] || idx[2] > maxCap)
                {
                    throw Err($"slice index out of range: {idx[0]}:{idx[1]}:{idx[2]}");
                }
            }
            else if (idx[0] < 0 || idx[0] > idx[1] || idx[1] > maxCap)
            {
                throw Err($"slice index out of range: {idx[0]}:{idx[1]}");
            }
            int lo = (int)idx[0], hi = (int)idx[1];
            switch (v.Kind)
            {
                case GoKind.String:
                {
                    byte[] b = Encoding.UTF8.GetBytes(v.AsString());
                    return TV.Str(Encoding.UTF8.GetString(b, lo, hi - lo));
                }
                case GoKind.Bytes:
                    return new TV(v.T, ((byte[])v.V!)[lo..hi]);
                default:
                {
                    var src = (IList)v.V!;
                    IList dst = ((GoSlice)v.T!).New();
                    for (int i = lo; i < hi; i++)
                    {
                        dst.Add(src[i]);
                    }
                    return new TV(v.T, dst);
                }
            }
        }

        public static bool IsTruthy(TV v)
        {
            if (!v.IsValid)
            {
                return false;
            }
            switch (v.Kind)
            {
                case GoKind.Slice:
                case GoKind.Map:
                case GoKind.String:
                case GoKind.Bytes:
                case GoKind.Raw:
                case GoKind.ByteArray:
                    return v.Len() > 0;
                case GoKind.Bool:
                    return (bool)v.V!;
                case GoKind.Complex:
                    return v.AsComplex() != Complex.Zero;
                case GoKind.Ptr:
                    return v.V is not null;
                case GoKind.Any:
                    return v.V is not null && IsTruthy(TV.FromAny(v.V));
                case GoKind.Int:
                    return v.AsInt() != 0;
                case GoKind.Float:
                    return v.AsFloat() != 0;
                case GoKind.Uint:
                    return v.AsUint() != 0;
                case GoKind.Struct:
                case GoKind.Time:
                    return true;
                default:
                    return false;
            }
        }

        private enum Class
        {
            Invalid,
            Bool,
            Int,
            Uint,
            Float,
            Complex,
            String,
            Other,
        }

        private static Class Classify(TV v) => !v.IsValid
            ? Class.Invalid
            : v.Kind switch
            {
                GoKind.Bool => Class.Bool,
                GoKind.Int => Class.Int,
                GoKind.Uint => Class.Uint,
                GoKind.Float => Class.Float,
                GoKind.Complex => Class.Complex,
                GoKind.String => Class.String,
                _ => Class.Other,
            };

        private static bool IsNilValue(TV v) => !v.IsValid || v.IsNil;

        private static bool ValuesEqual(TV a, TV b)
        {
            TV v1 = IndirectInterface(a);
            TV v2 = IndirectInterface(b);
            Class c1 = Classify(v1);
            Class c2 = Classify(v2);
            if (c1 == Class.Invalid || c2 == Class.Invalid)
            {
                return IsNilValue(v1) && IsNilValue(v2);
            }
            if (c1 == Class.Other || c2 == Class.Other)
            {
                if (v1.T!.Name != v2.T!.Name)
                {
                    throw Err($"incompatible types for comparison: {v1.T!.Name} and {v2.T!.Name}");
                }
                if (IsNilValue(v1) || IsNilValue(v2))
                {
                    return IsNilValue(v1) == IsNilValue(v2);
                }
                switch (v1.Kind)
                {
                    case GoKind.Ptr:
                        return ReferenceEquals(v1.V, v2.V);
                    case GoKind.Time:
                        return ((GoTime)v1.V!).Equals((GoTime)v2.V!);
                    case GoKind.Struct when Comparable(v1.T!):
                        return ((GoStruct)v1.V!).DeepEquals((GoStruct)v2.V!);
                    default:
                        throw Err($"non-comparable types for comparison: {v1.T!.Name} and {v2.T!.Name}");
                }
            }
            if (c1 == c2)
            {
                return c1 switch
                {
                    Class.Bool => (bool)v1.V! == (bool)v2.V!,
                    Class.Int => v1.AsInt() == v2.AsInt(),
                    Class.Uint => v1.AsUint() == v2.AsUint(),
                    Class.Float => v1.AsFloat() == v2.AsFloat(),
                    Class.Complex => v1.AsComplex() == v2.AsComplex(),
                    _ => v1.AsString() == v2.AsString(),
                };
            }
            if (c1 == Class.Int && c2 == Class.Uint)
            {
                return v1.AsInt() >= 0 && (ulong)v1.AsInt() == v2.AsUint();
            }
            if (c1 == Class.Uint && c2 == Class.Int)
            {
                return v2.AsInt() >= 0 && v1.AsUint() == (ulong)v2.AsInt();
            }
            throw Err($"incompatible types for comparison: {v1.T!.Name} and {v2.T!.Name}");
        }

        private static bool Comparable(GoType t) => t.Kind switch
        {
            GoKind.Slice or GoKind.Map or GoKind.Bytes or GoKind.Raw => false,
            GoKind.Struct => ((GoStructType)t).Fields.All(f => Comparable(f.Type)),
            _ => true,
        };

        private static bool OrderedComparison(string op, TV a, TV b)
        {
            TV v1 = IndirectInterface(a);
            TV v2 = IndirectInterface(b);
            Class c1 = Classify(v1);
            Class c2 = Classify(v2);
            if (c1 == Class.Float && c2 == Class.Float)
            {
                double f1 = v1.AsFloat(), f2 = v2.AsFloat();
                return op switch
                {
                    "lt" => f1 < f2,
                    "le" => f1 < f2 || f1 == f2,
                    "gt" => !(f1 < f2 || f1 == f2),
                    _ => !(f1 < f2),
                };
            }
            int rel;
            if (c1 == Class.Int && c2 == Class.Int)
            {
                rel = v1.AsInt().CompareTo(v2.AsInt());
            }
            else if (c1 == Class.Uint && c2 == Class.Uint)
            {
                rel = v1.AsUint().CompareTo(v2.AsUint());
            }
            else if (c1 == Class.Int && c2 == Class.Uint)
            {
                rel = v1.AsInt() < 0 ? -1 : ((ulong)v1.AsInt()).CompareTo(v2.AsUint());
            }
            else if (c1 == Class.Uint && c2 == Class.Int)
            {
                rel = v2.AsInt() < 0 ? 1 : v1.AsUint().CompareTo((ulong)v2.AsInt());
            }
            else if (c1 == Class.String && c2 == Class.String)
            {
                rel = Math.Sign(GoText.CompareUtf8(v1.AsString(), v2.AsString()));
            }
            else
            {
                throw Err($"incompatible types for ordered comparison: {TypeName(v1)} and {TypeName(v2)}");
            }
            return op switch
            {
                "lt" => rel < 0,
                "le" => rel <= 0,
                "gt" => rel > 0,
                _ => rel >= 0,
            };
        }

        private static string TypeName(TV v) => v.IsValid ? v.T!.Name : "nil";
    }
}
