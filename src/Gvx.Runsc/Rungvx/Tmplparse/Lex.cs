// Port of Go's text/template/parse/lex.go (Go 1.27). Positions count UTF-16
// code units of the .NET string instead of bytes; no error text prints them.

using System.Text;

namespace Gvx.Rungvx.Tmplparse;

internal enum ItemType
{
    Error,
    Bool,
    Char,
    CharConstant,
    Comment,
    Complex,
    Assign,
    Declare,
    EOF,
    Field,
    Identifier,
    LeftDelim,
    LeftParen,
    Number,
    Pipe,
    RawString,
    RightDelim,
    RightParen,
    Space,
    String,
    Text,
    Variable,
    Keyword,
    Block,
    Break,
    Continue,
    Dot,
    Define,
    Else,
    End,
    If,
    Nil,
    Range,
    Template,
    With,
}

internal readonly record struct Item(ItemType Typ, int Pos, string Val, int Line)
{
    public override string ToString()
    {
        if (Typ == ItemType.EOF)
        {
            return "EOF";
        }
        if (Typ == ItemType.Error)
        {
            return Val;
        }
        if (Typ > ItemType.Keyword)
        {
            return "<" + Val + ">";
        }
        if (Val.EnumerateRunes().Count() > 10)
        {
            return QuotePrec(Val, 10) + "...";
        }
        return GoText.Quote(Val);
    }

    private static string QuotePrec(string s, int prec) => GoText.Quote(Encoding.UTF8.GetBytes(s), prec);
}

internal sealed class Lexer
{
    private const int Eof = -1;
    private const string SpaceChars = " \t\r\n";
    private const char TrimMarker = '-';
    private const int TrimMarkerLen = 2;
    internal const string LeftComment = "/*";
    internal const string RightComment = "*/";

    private static readonly Dictionary<string, ItemType> s_key = new()
    {
        ["."] = ItemType.Dot,
        ["block"] = ItemType.Block,
        ["break"] = ItemType.Break,
        ["continue"] = ItemType.Continue,
        ["define"] = ItemType.Define,
        ["else"] = ItemType.Else,
        ["end"] = ItemType.End,
        ["if"] = ItemType.If,
        ["range"] = ItemType.Range,
        ["nil"] = ItemType.Nil,
        ["template"] = ItemType.Template,
        ["with"] = ItemType.With,
    };

    private delegate StateFn? StateFn(Lexer l);

    private string _input;
    private readonly string _leftDelim;
    private readonly string _rightDelim;
    private int _pos;
    private int _start;
    private bool _atEOF;
    private int _parenDepth;
    private int _line = 1;
    private int _startLine = 1;
    private Item _item;
    private bool _insideAction;

    public bool EmitComment;
    public bool BreakOK;
    public bool ContinueOK;

    public Lexer(string input, string left, string right)
    {
        _input = input;
        _leftDelim = left.Length == 0 ? "{{" : left;
        _rightDelim = right.Length == 0 ? "}}" : right;
    }

    private int Next()
    {
        if (_pos >= _input.Length)
        {
            _atEOF = true;
            return Eof;
        }
        Rune.DecodeFromUtf16(_input.AsSpan(_pos), out Rune r, out int w);
        _pos += w;
        if (r.Value == '\n')
        {
            _line++;
        }
        return r.Value;
    }

    private int Peek()
    {
        int r = Next();
        Backup();
        return r;
    }

    private void Backup()
    {
        if (!_atEOF && _pos > 0)
        {
            Rune.DecodeLastFromUtf16(_input.AsSpan(0, _pos), out Rune r, out int w);
            _pos -= w;
            if (r.Value == '\n')
            {
                _line--;
            }
        }
    }

    private Item ThisItem(ItemType t)
    {
        var i = new Item(t, _start, _input[_start.._pos], _startLine);
        _start = _pos;
        _startLine = _line;
        return i;
    }

    private StateFn? Emit(ItemType t) => EmitItem(ThisItem(t));

    private StateFn? EmitItem(Item i)
    {
        _item = i;
        return null;
    }

    private void Ignore()
    {
        _line += Count(_input.AsSpan(_start, _pos - _start), '\n');
        _start = _pos;
        _startLine = _line;
    }

    private bool Accept(string valid)
    {
        int r = Next();
        if (r >= 0 && valid.Contains((char)r) && r < 0x10000)
        {
            return true;
        }
        Backup();
        return false;
    }

    private void AcceptRun(string valid)
    {
        while (true)
        {
            int r = Next();
            if (!(r >= 0 && r < 0x10000 && valid.Contains((char)r)))
            {
                break;
            }
        }
        Backup();
    }

    private StateFn? Errorf(string msg)
    {
        _item = new Item(ItemType.Error, _start, msg, _startLine);
        _start = 0;
        _pos = 0;
        _input = "";
        return null;
    }

    public Item NextItem()
    {
        _item = new Item(ItemType.EOF, _pos, "EOF", _startLine);
        StateFn? state = _insideAction ? LexInsideAction : LexText;
        while (true)
        {
            state = state(this);
            if (state is null)
            {
                return _item;
            }
        }
    }

    private static int Count(ReadOnlySpan<char> s, char c)
    {
        int n = 0;
        foreach (char x in s)
        {
            if (x == c)
            {
                n++;
            }
        }
        return n;
    }

    private static StateFn? LexText(Lexer l)
    {
        int x = l._input.IndexOf(l._leftDelim, l._pos, StringComparison.Ordinal);
        if (x >= 0)
        {
            x -= l._pos;
            if (x > 0)
            {
                l._pos += x;
                int trimLength = 0;
                int delimEnd = l._pos + l._leftDelim.Length;
                if (HasLeftTrimMarker(l._input.AsSpan(delimEnd)))
                {
                    trimLength = RightTrimLength(l._input.AsSpan(l._start, l._pos - l._start));
                }
                l._pos -= trimLength;
                l._line += Count(l._input.AsSpan(l._start, l._pos - l._start), '\n');
                Item i = l.ThisItem(ItemType.Text);
                l._pos += trimLength;
                l.Ignore();
                if (i.Val.Length > 0)
                {
                    return l.EmitItem(i);
                }
            }
            return LexLeftDelim;
        }
        l._pos = l._input.Length;
        if (l._pos > l._start)
        {
            l._line += Count(l._input.AsSpan(l._start, l._pos - l._start), '\n');
            return l.Emit(ItemType.Text);
        }
        return l.Emit(ItemType.EOF);
    }

    private static int RightTrimLength(ReadOnlySpan<char> s) => s.Length - s.TrimEnd(SpaceChars).Length;

    private static int LeftTrimLength(ReadOnlySpan<char> s) => s.Length - s.TrimStart(SpaceChars).Length;

    private (bool Delim, bool TrimSpaces) AtRightDelim()
    {
        ReadOnlySpan<char> rest = _input.AsSpan(_pos);
        if (HasRightTrimMarker(rest) && rest[TrimMarkerLen..].StartsWith(_rightDelim, StringComparison.Ordinal))
        {
            return (true, true);
        }
        if (rest.StartsWith(_rightDelim, StringComparison.Ordinal))
        {
            return (true, false);
        }
        return (false, false);
    }

    private static StateFn? LexLeftDelim(Lexer l)
    {
        l._pos += l._leftDelim.Length;
        bool trimSpace = HasLeftTrimMarker(l._input.AsSpan(l._pos));
        int afterMarker = trimSpace ? TrimMarkerLen : 0;
        if (l._input.AsSpan(l._pos + afterMarker).StartsWith(LeftComment, StringComparison.Ordinal))
        {
            l._pos += afterMarker;
            l.Ignore();
            return LexComment;
        }
        Item i = l.ThisItem(ItemType.LeftDelim);
        l._insideAction = true;
        l._pos += afterMarker;
        l.Ignore();
        l._parenDepth = 0;
        return l.EmitItem(i);
    }

    private static StateFn? LexComment(Lexer l)
    {
        l._pos += LeftComment.Length;
        int x = l._input.IndexOf(RightComment, l._pos, StringComparison.Ordinal);
        if (x < 0)
        {
            return l.Errorf("unclosed comment");
        }
        l._pos = x + RightComment.Length;
        (bool delim, bool trimSpace) = l.AtRightDelim();
        if (!delim)
        {
            return l.Errorf("comment ends before closing delimiter");
        }
        l._line += Count(l._input.AsSpan(l._start, l._pos - l._start), '\n');
        Item i = l.ThisItem(ItemType.Comment);
        if (trimSpace)
        {
            l._pos += TrimMarkerLen;
        }
        l._pos += l._rightDelim.Length;
        if (trimSpace)
        {
            l._pos += LeftTrimLength(l._input.AsSpan(l._pos));
        }
        l.Ignore();
        if (l.EmitComment)
        {
            return l.EmitItem(i);
        }
        return LexText;
    }

    private static StateFn? LexRightDelim(Lexer l)
    {
        (_, bool trimSpace) = l.AtRightDelim();
        if (trimSpace)
        {
            l._pos += TrimMarkerLen;
            l.Ignore();
        }
        l._pos += l._rightDelim.Length;
        Item i = l.ThisItem(ItemType.RightDelim);
        if (trimSpace)
        {
            l._pos += LeftTrimLength(l._input.AsSpan(l._pos));
            l.Ignore();
        }
        l._insideAction = false;
        return l.EmitItem(i);
    }

    private static StateFn? LexInsideAction(Lexer l)
    {
        (bool delim, _) = l.AtRightDelim();
        if (delim)
        {
            if (l._parenDepth == 0)
            {
                return LexRightDelim;
            }
            return l.Errorf("unclosed left paren");
        }
        int r = l.Next();
        switch (r)
        {
            case Eof:
                return l.Errorf("unclosed action");
            case ' ' or '\t' or '\r' or '\n':
                l.Backup();
                return LexSpace;
            case '=':
                return l.Emit(ItemType.Assign);
            case ':':
                if (l.Next() != '=')
                {
                    return l.Errorf("expected :=");
                }
                return l.Emit(ItemType.Declare);
            case '|':
                return l.Emit(ItemType.Pipe);
            case '"':
                return LexQuote;
            case '`':
                return LexRawQuote;
            case '$':
                return LexVariable;
            case '\'':
                return LexChar;
        }
        if (r == '.')
        {
            if (l._pos < l._input.Length)
            {
                char c = l._input[l._pos];
                if (c < '0' || '9' < c)
                {
                    return LexField;
                }
            }
            l.Backup();
            return LexNumber;
        }
        if (r == '+' || r == '-' || ('0' <= r && r <= '9'))
        {
            l.Backup();
            return LexNumber;
        }
        if (IsAlphaNumeric(r))
        {
            l.Backup();
            return LexIdentifier;
        }
        if (r == '(')
        {
            l._parenDepth++;
            return l.Emit(ItemType.LeftParen);
        }
        if (r == ')')
        {
            l._parenDepth--;
            if (l._parenDepth < 0)
            {
                return l.Errorf("unexpected right paren");
            }
            return l.Emit(ItemType.RightParen);
        }
        if (r <= 0x7f && GoText.IsPrint(r))
        {
            return l.Emit(ItemType.Char);
        }
        return l.Errorf("unrecognized character in action: " + SharpU(r));
    }

    /// <summary>fmt's %#U of a rune.</summary>
    internal static string SharpU(int r)
    {
        string s = "U+" + r.ToString(r > 0xffff ? "X" : "X4", System.Globalization.CultureInfo.InvariantCulture);
        if (r < 0)
        {
            return "U+FFFFFFFFFFFFFFFF";
        }
        if (GoText.IsPrint(r))
        {
            s += " '" + char.ConvertFromUtf32(r) + "'";
        }
        return s;
    }

    private static StateFn? LexSpace(Lexer l)
    {
        int numSpaces = 0;
        while (true)
        {
            int r = l.Peek();
            if (!IsSpace(r))
            {
                break;
            }
            l.Next();
            numSpaces++;
        }
        ReadOnlySpan<char> back = l._input.AsSpan(l._pos - 1);
        if (HasRightTrimMarker(back) && back[TrimMarkerLen..].StartsWith(l._rightDelim, StringComparison.Ordinal))
        {
            l.Backup();
            if (numSpaces == 1)
            {
                return LexRightDelim;
            }
        }
        return l.Emit(ItemType.Space);
    }

    private static StateFn? LexIdentifier(Lexer l)
    {
        while (true)
        {
            int r = l.Next();
            if (IsAlphaNumeric(r))
            {
                continue;
            }
            l.Backup();
            string word = l._input[l._start..l._pos];
            if (!l.AtTerminator())
            {
                return l.Errorf("bad character " + SharpU(r));
            }
            if (s_key.TryGetValue(word, out ItemType item) && item > ItemType.Keyword)
            {
                if ((item == ItemType.Break && !l.BreakOK) || (item == ItemType.Continue && !l.ContinueOK))
                {
                    return l.Emit(ItemType.Identifier);
                }
                return l.Emit(item);
            }
            if (word[0] == '.')
            {
                return l.Emit(ItemType.Field);
            }
            if (word is "true" or "false")
            {
                return l.Emit(ItemType.Bool);
            }
            return l.Emit(ItemType.Identifier);
        }
    }

    private static StateFn? LexField(Lexer l) => LexFieldOrVariable(l, ItemType.Field);

    private static StateFn? LexVariable(Lexer l)
    {
        if (l.AtTerminator())
        {
            return l.Emit(ItemType.Variable);
        }
        return LexFieldOrVariable(l, ItemType.Variable);
    }

    private static StateFn? LexFieldOrVariable(Lexer l, ItemType typ)
    {
        if (l.AtTerminator())
        {
            return typ == ItemType.Variable ? l.Emit(ItemType.Variable) : l.Emit(ItemType.Dot);
        }
        int r;
        while (true)
        {
            r = l.Next();
            if (!IsAlphaNumeric(r))
            {
                l.Backup();
                break;
            }
        }
        if (!l.AtTerminator())
        {
            return l.Errorf("bad character " + SharpU(r));
        }
        return l.Emit(typ);
    }

    private bool AtTerminator()
    {
        int r = Peek();
        if (IsSpace(r))
        {
            return true;
        }
        if (r is Eof or '.' or ',' or '|' or ':' or ')' or '(')
        {
            return true;
        }
        return _input.AsSpan(_pos).StartsWith(_rightDelim, StringComparison.Ordinal);
    }

    private static StateFn? LexChar(Lexer l)
    {
        while (true)
        {
            int c = l.Next();
            if (c == '\\')
            {
                int r = l.Next();
                if (r != Eof && r != '\n')
                {
                    continue;
                }
                return l.Errorf("unterminated character constant");
            }
            if (c is Eof or '\n')
            {
                return l.Errorf("unterminated character constant");
            }
            if (c == '\'')
            {
                break;
            }
        }
        return l.Emit(ItemType.CharConstant);
    }

    private static StateFn? LexNumber(Lexer l)
    {
        if (!l.ScanNumber())
        {
            return l.Errorf("bad number syntax: " + GoText.Quote(l._input[l._start..l._pos]));
        }
        int sign = l.Peek();
        if (sign is '+' or '-')
        {
            if (!l.ScanNumber() || l._input[l._pos - 1] != 'i')
            {
                return l.Errorf("bad number syntax: " + GoText.Quote(l._input[l._start..l._pos]));
            }
            return l.Emit(ItemType.Complex);
        }
        return l.Emit(ItemType.Number);
    }

    private bool ScanNumber()
    {
        Accept("+-");
        string digits = "0123456789_";
        if (Accept("0"))
        {
            if (Accept("xX"))
            {
                digits = "0123456789abcdefABCDEF_";
            }
            else if (Accept("oO"))
            {
                digits = "01234567_";
            }
            else if (Accept("bB"))
            {
                digits = "01_";
            }
        }
        AcceptRun(digits);
        if (Accept("."))
        {
            AcceptRun(digits);
        }
        if (digits.Length == 10 + 1 && Accept("eE"))
        {
            Accept("+-");
            AcceptRun("0123456789_");
        }
        if (digits.Length == 16 + 6 + 1 && Accept("pP"))
        {
            Accept("+-");
            AcceptRun("0123456789_");
        }
        Accept("i");
        if (IsAlphaNumeric(Peek()))
        {
            Next();
            return false;
        }
        return true;
    }

    private static StateFn? LexQuote(Lexer l)
    {
        while (true)
        {
            int c = l.Next();
            if (c == '\\')
            {
                int r = l.Next();
                if (r != Eof && r != '\n')
                {
                    continue;
                }
                return l.Errorf("unterminated quoted string");
            }
            if (c is Eof or '\n')
            {
                return l.Errorf("unterminated quoted string");
            }
            if (c == '"')
            {
                break;
            }
        }
        return l.Emit(ItemType.String);
    }

    private static StateFn? LexRawQuote(Lexer l)
    {
        while (true)
        {
            int c = l.Next();
            if (c == Eof)
            {
                return l.Errorf("unterminated raw quoted string");
            }
            if (c == '`')
            {
                break;
            }
        }
        return l.Emit(ItemType.RawString);
    }

    private static bool IsSpace(int r) => r is ' ' or '\t' or '\r' or '\n';

    private static bool IsAlphaNumeric(int r) =>
        r == '_' || (r >= 0 && r <= 0x10FFFF && !(r is >= 0xD800 and <= 0xDFFF) && (Rune.IsLetter(new Rune(r)) || Rune.GetUnicodeCategory(new Rune(r)) == System.Globalization.UnicodeCategory.DecimalDigitNumber));

    private static bool HasLeftTrimMarker(ReadOnlySpan<char> s) => s.Length >= 2 && s[0] == TrimMarker && IsSpace(s[1]);

    private static bool HasRightTrimMarker(ReadOnlySpan<char> s) => s.Length >= 2 && IsSpace(s[0]) && s[1] == TrimMarker;
}
