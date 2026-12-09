// Port of Go's text/template/parse/parse.go (Go 1.27): the parser. Go
// reports errors by panicking with an error; the port throws
// TemplateParseException and Parse catches it.

using System.Globalization;

namespace Gvx.Rungvx.Tmplparse;

/// <summary>A parse error with Go's text.</summary>
internal sealed class TemplateParseException(string message) : Exception(message);

internal sealed class Tree
{
    public string Name;
    public string ParseName = "";
    public ListNode? Root;

    private Lexer? _lex;
    private readonly Item[] _token = new Item[3];
    private int _peekCount;
    private List<string> _vars = [];
    private Dictionary<string, Tree>? _treeSet;
    private ISet<string>? _funcs;
    private int _actionLine;
    private int _rangeDepth;
    private int _stackDepth;
    private const int MaxStackDepth = 10000;

    private Tree(string name) => Name = name;

    /// <summary>parse.Parse: returns the tree set, or null and Go's error text.</summary>
    public static Dictionary<string, Tree>? Parse(string name, string text, string leftDelim, string rightDelim, ISet<string> funcs, out string? err)
    {
        var treeSet = new Dictionary<string, Tree>();
        var t = new Tree(name);
        err = t.ParseText(text, leftDelim, rightDelim, treeSet, funcs);
        return err is null ? treeSet : null;
    }

    private string? ParseText(string text, string leftDelim, string rightDelim, Dictionary<string, Tree> treeSet, ISet<string> funcs)
    {
        try
        {
            ParseName = Name;
            var lexer = new Lexer(text, leftDelim, rightDelim);
            StartParse(funcs, lexer, treeSet);
            DoParse();
            Add();
            StopParse();
            return null;
        }
        catch (TemplateParseException e)
        {
            StopParse();
            return e.Message;
        }
    }

    private Item Next()
    {
        if (_peekCount > 0)
        {
            _peekCount--;
        }
        else
        {
            _token[0] = _lex!.NextItem();
        }
        return _token[_peekCount];
    }

    private void Backup() => _peekCount++;

    private void Backup2(Item t1)
    {
        _token[1] = t1;
        _peekCount = 2;
    }

    private void Backup3(Item t2, Item t1)
    {
        _token[1] = t1;
        _token[2] = t2;
        _peekCount = 3;
    }

    private Item Peek()
    {
        if (_peekCount > 0)
        {
            return _token[_peekCount - 1];
        }
        _peekCount = 1;
        _token[0] = _lex!.NextItem();
        return _token[0];
    }

    private Item NextNonSpace()
    {
        Item token;
        while (true)
        {
            token = Next();
            if (token.Typ != ItemType.Space)
            {
                break;
            }
        }
        return token;
    }

    private Item PeekNonSpace()
    {
        Item token = NextNonSpace();
        Backup();
        return token;
    }

    private TemplateParseException Errorf(string msg)
    {
        Root = null;
        return new TemplateParseException($"template: {ParseName}:{_token[0].Line.ToString(CultureInfo.InvariantCulture)}: {msg}");
    }

    private Item Expect(ItemType expected, string context)
    {
        Item token = NextNonSpace();
        if (token.Typ != expected)
        {
            throw Unexpected(token, context);
        }
        return token;
    }

    private Item ExpectOneOf(ItemType e1, ItemType e2, string context)
    {
        Item token = NextNonSpace();
        if (token.Typ != e1 && token.Typ != e2)
        {
            throw Unexpected(token, context);
        }
        return token;
    }

    private TemplateParseException Unexpected(Item token, string context)
    {
        if (token.Typ == ItemType.Error)
        {
            string extra = "";
            if (_actionLine != 0 && _actionLine != token.Line)
            {
                extra = $" in action started at {ParseName}:{_actionLine.ToString(CultureInfo.InvariantCulture)}";
                if (token.Val.EndsWith(" action", StringComparison.Ordinal))
                {
                    extra = extra[" in action".Length..];
                }
            }
            return Errorf(token + extra);
        }
        return Errorf($"unexpected {token} in {context}");
    }

    private void StartParse(ISet<string>? funcs, Lexer lex, Dictionary<string, Tree> treeSet)
    {
        Root = null;
        _lex = lex;
        _vars = ["$"];
        _funcs = funcs;
        _treeSet = treeSet;
        _stackDepth = 0;
        lex.EmitComment = false;
        lex.BreakOK = !HasFunction("break");
        lex.ContinueOK = !HasFunction("continue");
    }

    private void StopParse()
    {
        _lex = null;
        _vars = [];
        _funcs = null;
        _treeSet = null;
    }

    private void Add()
    {
        _treeSet!.TryGetValue(Name, out Tree? tree);
        if (tree is null || IsEmptyTree(tree.Root))
        {
            _treeSet[Name] = this;
            return;
        }
        if (!IsEmptyTree(Root))
        {
            throw Errorf($"template: multiple definition of template {GoText.Quote(Name)}");
        }
    }

    public static bool IsEmptyTree(Node? n)
    {
        switch (n)
        {
            case null:
                return true;
            case ActionNode:
                return false;
            case CommentNode:
                return true;
            case IfNode:
                return false;
            case ListNode l:
                foreach (Node node in l.Nodes)
                {
                    if (!IsEmptyTree(node))
                    {
                        return false;
                    }
                }
                return true;
            case RangeNode:
            case TemplateNode:
                return false;
            case TextNode t:
                return t.Text.AsSpan().Trim(" \t\n\v\f\r\u0085\u00A0").Length == 0;
            case WithNode:
                return false;
            default:
                throw new InvalidOperationException("unknown node: " + n);
        }
    }

    private void DoParse()
    {
        Root = new ListNode(Peek().Pos);
        while (Peek().Typ != ItemType.EOF)
        {
            if (Peek().Typ == ItemType.LeftDelim)
            {
                Item delim = Next();
                if (NextNonSpace().Typ == ItemType.Define)
                {
                    var newT = new Tree("definition") { ParseName = ParseName };
                    newT.StartParse(_funcs, _lex!, _treeSet!);
                    newT.ParseDefinition();
                    continue;
                }
                Backup2(delim);
            }
            Node n = TextOrAction();
            if (n.Type is NodeType.End or NodeType.Else)
            {
                throw Errorf($"unexpected {n}");
            }
            Root.Nodes.Add(n);
        }
    }

    private void ParseDefinition()
    {
        const string context = "define clause";
        Item name = ExpectOneOf(ItemType.String, ItemType.RawString, context);
        if (!GoText.TryUnquote(name.Val, out string unq))
        {
            throw Errorf(GoText.ErrSyntaxText);
        }
        Name = unq;
        Expect(ItemType.RightDelim, context);
        (Root, Node end) = ItemList();
        if (end.Type != NodeType.End)
        {
            throw Errorf($"unexpected {end} in {context}");
        }
        Add();
        StopParse();
    }

    private (ListNode List, Node Next) ItemList()
    {
        var list = new ListNode(PeekNonSpace().Pos);
        while (PeekNonSpace().Typ != ItemType.EOF)
        {
            Node n = TextOrAction();
            if (n.Type is NodeType.End or NodeType.Else)
            {
                return (list, n);
            }
            list.Nodes.Add(n);
        }
        throw Errorf("unexpected EOF");
    }

    private Node TextOrAction()
    {
        Item token = NextNonSpace();
        switch (token.Typ)
        {
            case ItemType.Text:
                return new TextNode(token.Pos, token.Val);
            case ItemType.LeftDelim:
                _actionLine = token.Line;
                try
                {
                    return Action();
                }
                finally
                {
                    _actionLine = 0;
                }
            case ItemType.Comment:
                return new CommentNode(token.Pos, token.Val);
            default:
                throw Unexpected(token, "input");
        }
    }

    private Node Action()
    {
        Item token = NextNonSpace();
        switch (token.Typ)
        {
            case ItemType.Block:
                return BlockControl();
            case ItemType.Break:
                return BreakControl(token.Pos, token.Line);
            case ItemType.Continue:
                return ContinueControl(token.Pos, token.Line);
            case ItemType.Else:
                return ElseControl();
            case ItemType.End:
                return EndControl();
            case ItemType.If:
                return IfControl();
            case ItemType.Range:
                return RangeControl();
            case ItemType.Template:
                return TemplateControl();
            case ItemType.With:
                return WithControl();
        }
        Backup();
        Item t = Peek();
        return new ActionNode(t.Pos, t.Line, Pipeline("command", ItemType.RightDelim));
    }

    private BreakNode BreakControl(int pos, int line)
    {
        Item token = NextNonSpace();
        if (token.Typ != ItemType.RightDelim)
        {
            throw Unexpected(token, "{{break}}");
        }
        if (_rangeDepth == 0)
        {
            throw Errorf("{{break}} outside {{range}}");
        }
        return new BreakNode(pos, line);
    }

    private ContinueNode ContinueControl(int pos, int line)
    {
        Item token = NextNonSpace();
        if (token.Typ != ItemType.RightDelim)
        {
            throw Unexpected(token, "{{continue}}");
        }
        if (_rangeDepth == 0)
        {
            throw Errorf("{{continue}} outside {{range}}");
        }
        return new ContinueNode(pos, line);
    }

    private PipeNode Pipeline(string context, ItemType end)
    {
        Item token = PeekNonSpace();
        var pipe = new PipeNode(token.Pos, token.Line);
    decls:
        Item v = PeekNonSpace();
        if (v.Typ == ItemType.Variable)
        {
            Next();
            Item tokenAfterVariable = Peek();
            Item next = PeekNonSpace();
            if (next.Typ is ItemType.Assign or ItemType.Declare)
            {
                pipe.IsAssign = next.Typ == ItemType.Assign;
                NextNonSpace();
                pipe.Decl.Add(new VariableNode(v.Pos, v.Val));
                _vars.Add(v.Val);
            }
            else if (next.Typ == ItemType.Char && next.Val == ",")
            {
                NextNonSpace();
                pipe.Decl.Add(new VariableNode(v.Pos, v.Val));
                _vars.Add(v.Val);
                if (context == "range" && pipe.Decl.Count < 2)
                {
                    switch (PeekNonSpace().Typ)
                    {
                        case ItemType.Variable:
                        case ItemType.RightDelim:
                        case ItemType.RightParen:
                            goto decls;
                        default:
                            throw Errorf("range can only initialize variables");
                    }
                }
                throw Errorf($"too many declarations in {context}");
            }
            else if (tokenAfterVariable.Typ == ItemType.Space)
            {
                Backup3(v, tokenAfterVariable);
            }
            else
            {
                Backup2(v);
            }
        }
        while (true)
        {
            Item t = NextNonSpace();
            if (t.Typ == end)
            {
                CheckPipeline(pipe, context);
                return pipe;
            }
            switch (t.Typ)
            {
                case ItemType.Bool:
                case ItemType.CharConstant:
                case ItemType.Complex:
                case ItemType.Dot:
                case ItemType.Field:
                case ItemType.Identifier:
                case ItemType.Number:
                case ItemType.Nil:
                case ItemType.RawString:
                case ItemType.String:
                case ItemType.Variable:
                case ItemType.LeftParen:
                    Backup();
                    pipe.Cmds.Add(Command());
                    break;
                default:
                    throw Unexpected(t, context);
            }
        }
    }

    private void CheckPipeline(PipeNode pipe, string context)
    {
        if (pipe.Cmds.Count == 0)
        {
            throw Errorf($"missing value for {context}");
        }
        for (int i = 1; i < pipe.Cmds.Count; i++)
        {
            switch (pipe.Cmds[i].Args[0].Type)
            {
                case NodeType.Bool:
                case NodeType.Dot:
                case NodeType.Nil:
                case NodeType.Number:
                case NodeType.String:
                    throw Errorf($"non executable command in pipeline stage {(i + 1).ToString(CultureInfo.InvariantCulture)}");
            }
        }
    }

    private (int Pos, int Line, PipeNode Pipe, ListNode List, ListNode? ElseList) ParseControl(string context)
    {
        int nvars = _vars.Count;
        try
        {
            PipeNode pipe = Pipeline(context, ItemType.RightDelim);
            if (context == "range")
            {
                _rangeDepth++;
            }
            (ListNode list, Node next) = ItemList();
            if (context == "range")
            {
                _rangeDepth--;
            }
            ListNode? elseList = null;
            if (next.Type == NodeType.Else)
            {
                if (context == "if" && Peek().Typ == ItemType.If)
                {
                    Next();
                    elseList = new ListNode(next.Pos);
                    elseList.Nodes.Add(IfControl());
                }
                else if (context == "with" && Peek().Typ == ItemType.With)
                {
                    Next();
                    elseList = new ListNode(next.Pos);
                    elseList.Nodes.Add(WithControl());
                }
                else
                {
                    (elseList, next) = ItemList();
                    if (next.Type != NodeType.End)
                    {
                        throw Errorf($"expected end; found {next}");
                    }
                }
            }
            return (pipe.Pos, pipe.Line, pipe, list, elseList);
        }
        finally
        {
            if (_vars.Count > nvars)
            {
                _vars.RemoveRange(nvars, _vars.Count - nvars);
            }
        }
    }

    private IfNode IfControl()
    {
        var c = ParseControl("if");
        return new IfNode(c.Pos, c.Line, c.Pipe, c.List, c.ElseList);
    }

    private RangeNode RangeControl()
    {
        var c = ParseControl("range");
        return new RangeNode(c.Pos, c.Line, c.Pipe, c.List, c.ElseList);
    }

    private WithNode WithControl()
    {
        var c = ParseControl("with");
        return new WithNode(c.Pos, c.Line, c.Pipe, c.List, c.ElseList);
    }

    private EndNode EndControl() => new(Expect(ItemType.RightDelim, "end").Pos);

    private ElseNode ElseControl()
    {
        Item peek = PeekNonSpace();
        if (peek.Typ is ItemType.If or ItemType.With)
        {
            return new ElseNode(peek.Pos, peek.Line);
        }
        Item token = Expect(ItemType.RightDelim, "else");
        return new ElseNode(token.Pos, token.Line);
    }

    private TemplateNode BlockControl()
    {
        const string context = "block clause";
        Item token = NextNonSpace();
        string name = ParseTemplateName(token, context);
        PipeNode pipe = Pipeline(context, ItemType.RightDelim);
        var block = new Tree(name) { ParseName = ParseName };
        block.StartParse(_funcs, _lex!, _treeSet!);
        (block.Root, Node end) = block.ItemList();
        if (end.Type != NodeType.End)
        {
            throw Errorf($"unexpected {end} in {context}");
        }
        block.Add();
        block.StopParse();
        return new TemplateNode(token.Pos, token.Line, name, pipe);
    }

    private TemplateNode TemplateControl()
    {
        const string context = "template clause";
        Item token = NextNonSpace();
        string name = ParseTemplateName(token, context);
        PipeNode? pipe = null;
        if (NextNonSpace().Typ != ItemType.RightDelim)
        {
            Backup();
            pipe = Pipeline(context, ItemType.RightDelim);
        }
        return new TemplateNode(token.Pos, token.Line, name, pipe);
    }

    private string ParseTemplateName(Item token, string context)
    {
        if (token.Typ is ItemType.String or ItemType.RawString)
        {
            if (!GoText.TryUnquote(token.Val, out string s))
            {
                throw Errorf(GoText.ErrSyntaxText);
            }
            return s;
        }
        throw Unexpected(token, context);
    }

    private CommandNode Command()
    {
        var cmd = new CommandNode(PeekNonSpace().Pos);
        while (true)
        {
            PeekNonSpace();
            Node? operand = Operand();
            if (operand is not null)
            {
                cmd.Args.Add(operand);
            }
            Item token = Next();
            switch (token.Typ)
            {
                case ItemType.Space:
                    continue;
                case ItemType.RightDelim:
                case ItemType.RightParen:
                    Backup();
                    break;
                case ItemType.Pipe:
                    break;
                default:
                    throw Unexpected(token, "operand");
            }
            break;
        }
        if (cmd.Args.Count == 0)
        {
            throw Errorf("empty command");
        }
        return cmd;
    }

    private Node? Operand()
    {
        Node? node = Term();
        if (node is null)
        {
            return null;
        }
        if (Peek().Typ == ItemType.Field)
        {
            var chain = new ChainNode(Peek().Pos, node);
            while (Peek().Typ == ItemType.Field)
            {
                chain.Add(Next().Val);
            }
            switch (node.Type)
            {
                case NodeType.Field:
                    node = new FieldNode(chain.Pos, chain.ToString());
                    break;
                case NodeType.Variable:
                    node = new VariableNode(chain.Pos, chain.ToString());
                    break;
                case NodeType.Bool:
                case NodeType.String:
                case NodeType.Number:
                case NodeType.Nil:
                case NodeType.Dot:
                    throw Errorf($"unexpected . after term {GoText.Quote(node.ToString())}");
                default:
                    node = chain;
                    break;
            }
        }
        return node;
    }

    private Node? Term()
    {
        Item token = NextNonSpace();
        switch (token.Typ)
        {
            case ItemType.Identifier:
                if (!HasFunction(token.Val))
                {
                    throw Errorf($"function {GoText.Quote(token.Val)} not defined");
                }
                return new IdentifierNode(token.Pos, token.Val);
            case ItemType.Dot:
                return new DotNode(token.Pos);
            case ItemType.Nil:
                return new NilNode(token.Pos);
            case ItemType.Variable:
                return UseVar(token.Pos, token.Val);
            case ItemType.Field:
                return new FieldNode(token.Pos, token.Val);
            case ItemType.Bool:
                return new BoolNode(token.Pos, token.Val == "true");
            case ItemType.CharConstant:
            case ItemType.Complex:
            case ItemType.Number:
            {
                NumberNode? number = NumberNode.New(token.Pos, token.Val, token.Typ, out string? err);
                if (number is null)
                {
                    throw Errorf(err!);
                }
                return number;
            }
            case ItemType.LeftParen:
                if (_stackDepth >= MaxStackDepth)
                {
                    throw Errorf("max expression depth exceeded");
                }
                _stackDepth++;
                try
                {
                    return Pipeline("parenthesized pipeline", ItemType.RightParen);
                }
                finally
                {
                    _stackDepth--;
                }
            case ItemType.String:
            case ItemType.RawString:
                if (!GoText.TryUnquote(token.Val, out string s))
                {
                    throw Errorf(GoText.ErrSyntaxText);
                }
                return new StringNode(token.Pos, token.Val, s);
        }
        Backup();
        return null;
    }

    private bool HasFunction(string name) => _funcs?.Contains(name) ?? false;

    private VariableNode UseVar(int pos, string name)
    {
        var v = new VariableNode(pos, name);
        foreach (string varName in _vars)
        {
            if (varName == v.Ident[0])
            {
                return v;
            }
        }
        throw Errorf($"undefined variable {GoText.Quote(v.Ident[0])}");
    }
}
