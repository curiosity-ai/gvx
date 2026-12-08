// Port of google.golang.org/protobuf's encoding/prototext decoder
// (encoding/prototext/decode.go) and its tokenizer
// (internal/encoding/text/decode.go, decode_token.go, decode_number.go,
// decode_string.go).
//
// Go prefixes errors with "proto: ", using non-breaking spaces in some
// binaries (internal/detrand); this port always uses regular spaces.
// Extensions are not resolved, since no global registry exists in C#: an
// extension name is an unknown field, as in Go when it is not registered.
// The expanded google.protobuf.Any form needs a registry too and fails.

using System.Buffers;
using System.Collections;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace Gvx.Proto;

// Gvx.Base also declares Gvx.ByteString; this file means the protobuf one.
using ByteString = Google.Protobuf.ByteString;

/// <summary>Go prototext.Unmarshal.</summary>
public static class ProtoTextDecoder
{
    /// <summary>
    /// Go: prototext.Unmarshal. Resets m, then merges the text b into it.
    /// Returns null on success, or Go's error text.
    /// </summary>
    public static string? Unmarshal(ReadOnlySpan<byte> b, IMessage m)
    {
        // Go: proto.Reset.
        foreach (FieldDescriptor fd in m.Descriptor.Fields.InFieldNumberOrder())
        {
            fd.Accessor.Clear(m);
        }
        var d = new Decoder(b.ToArray());
        try
        {
            d.UnmarshalMessage(m, checkDelims: false);
            return null;
        }
        catch (TextError e)
        {
            return "proto: " + e.Message;
        }
    }

    private sealed class TextError(string message) : Exception(message);

    private enum Kind : byte
    {
        Invalid,
        EOF,
        Name,
        Scalar,
        MessageOpen,
        MessageClose,
        ListOpen,
        ListClose,
        Comma,
        Semicolon,
    }

    private const byte IdentName = 1;
    private const byte TypeName = 2;
    private const byte FieldNumber = 3;
    private const byte HasSeparator = 1 << 7;

    private const byte NumberValue = 1;
    private const byte StringValue = 2;
    private const byte LiteralValue = 3;

    private const byte NumDec = 0;
    private const byte NumHex = 1;
    private const byte NumOct = 2;
    private const byte NumFloat = 4;
    private const byte IsNegative = 1 << 7;

    private struct Token
    {
        public Kind Kind;
        public byte Attrs;
        public byte NumAttrs;
        public int Pos;
        public int RawLen;
        public byte[]? Str;
    }

    private struct Number
    {
        public byte Kind;
        public bool Neg;
        public int Size;
        public int Sep;
    }

    private sealed class Decoder(byte[] orig)
    {
        private readonly byte[] _orig = orig;
        private int _in;
        private bool _lastWasPeek;
        private Token _lastToken;
        private TextError? _lastErr;
        private readonly List<byte> _openStack = [];

        private ReadOnlySpan<byte> In => _orig.AsSpan(_in);

        private string Raw(in Token t) => Latin(_orig.AsSpan(t.Pos, t.RawLen));

        // Go strings hold bytes; error text keeps them as UTF-8.
        private static string Latin(ReadOnlySpan<byte> b) => Encoding.UTF8.GetString(b);

        // ------------------------------------------------------------ errors

        private (int Line, int Column) Position(int idx)
        {
            ReadOnlySpan<byte> b = _orig.AsSpan(0, idx);
            int line = b.Count((byte)'\n') + 1;
            int i = b.LastIndexOf((byte)'\n');
            if (i >= 0)
            {
                b = b[(i + 1)..];
            }
            return (line, RuneCount(b) + 1);
        }

        private static int RuneCount(ReadOnlySpan<byte> b)
        {
            int n = 0;
            while (!b.IsEmpty)
            {
                b = b[DecodeRune(b, out _)..];
                n++;
            }
            return n;
        }

        // Go: utf8.DecodeRune; an invalid byte decodes as U+FFFD of size 1.
        private static int DecodeRune(ReadOnlySpan<byte> b, out int r)
        {
            if (Rune.DecodeFromUtf8(b, out Rune rr, out int size) != OperationStatus.Done)
            {
                r = 0xFFFD;
                return 1;
            }
            r = rr.Value;
            return size;
        }

        private TextError NewError(int pos, string msg)
        {
            (int line, int col) = Position(pos);
            return new TextError($"(line {line}:{col}): {msg}");
        }

        private TextError SyntaxError(int pos, string msg)
        {
            (int line, int col) = Position(pos);
            return new TextError($"syntax error (line {line}:{col}): {msg}");
        }

        private TextError NewSyntaxError(string msg) => SyntaxError(_in, msg);

        private TextError UnexpectedTokenError(in Token tok) => SyntaxError(tok.Pos, $"unexpected token: {Raw(tok)}");

        private static TextError UnexpectedEOF() => new("unexpected EOF");

        // ---------------------------------------------------------- tokenizer

        public Token Peek()
        {
            if (!_lastWasPeek)
            {
                try
                {
                    _lastToken = ReadToken();
                    _lastErr = null;
                }
                catch (TextError e)
                {
                    _lastToken = default;
                    _lastErr = e;
                }
            }
            _lastWasPeek = true;
            return _lastErr is not null ? throw _lastErr : _lastToken;
        }

        public Token Read()
        {
            if (_lastWasPeek)
            {
                _lastWasPeek = false;
                return _lastErr is not null ? throw _lastErr : _lastToken;
            }
            return ReadToken();
        }

        private Token ReadToken()
        {
            Token tok = ParseNext(_lastToken.Kind);
            if (tok.Kind is Kind.Comma or Kind.Semicolon)
            {
                tok = ParseNext(tok.Kind);
            }
            _lastToken = tok;
            return tok;
        }

        private static string MismatchedFmt(byte ch) => $"mismatched close character {QuoteRune(ch)}";

        private static string UnexpectedFmt(byte ch) => $"unexpected character {QuoteRune(ch)}";

        // Go's %q of a byte value (a rune below 0x100).
        private static string QuoteRune(int r) => GoText.QuoteRune(r);

        private Token ParseNext(Kind lastKind)
        {
            Consume(0);
            bool isEOF = _in == _orig.Length;
            switch (lastKind)
            {
                case Kind.EOF:
                    return ConsumeToken(Kind.EOF, 0, 0);

                case Kind.Invalid:
                    return isEOF ? ConsumeToken(Kind.EOF, 0, 0) : ParseFieldName();

                case Kind.Name:
                {
                    if (isEOF)
                    {
                        throw UnexpectedEOF();
                    }
                    byte ch = _orig[_in];
                    switch (ch)
                    {
                        case (byte)'{' or (byte)'<':
                            _openStack.Add(ch);
                            return ConsumeToken(Kind.MessageOpen, 1, 0);
                        case (byte)'[':
                            _openStack.Add(ch);
                            return ConsumeToken(Kind.ListOpen, 1, 0);
                        default:
                            return ParseScalar();
                    }
                }

                case Kind.Scalar:
                case Kind.MessageClose:
                case Kind.ListClose:
                {
                    (Kind openKind, byte closeCh) = CurrentOpenKind();
                    switch (openKind)
                    {
                        case Kind.Invalid:
                            if (isEOF)
                            {
                                return ConsumeToken(Kind.EOF, 0, 0);
                            }
                            return _orig[_in] switch
                            {
                                (byte)',' => ConsumeToken(Kind.Comma, 1, 0),
                                (byte)';' => ConsumeToken(Kind.Semicolon, 1, 0),
                                _ => ParseFieldName(),
                            };

                        case Kind.MessageOpen:
                        {
                            if (isEOF)
                            {
                                throw UnexpectedEOF();
                            }
                            byte ch = _orig[_in];
                            if (ch == closeCh)
                            {
                                _openStack.RemoveAt(_openStack.Count - 1);
                                return ConsumeToken(Kind.MessageClose, 1, 0);
                            }
                            if (ch == OtherCloseChar(closeCh))
                            {
                                throw NewSyntaxError(MismatchedFmt(ch));
                            }
                            return ch switch
                            {
                                (byte)',' => ConsumeToken(Kind.Comma, 1, 0),
                                (byte)';' => ConsumeToken(Kind.Semicolon, 1, 0),
                                _ => ParseFieldName(),
                            };
                        }

                        case Kind.ListOpen when lastKind != Kind.ListClose:
                        {
                            if (isEOF)
                            {
                                throw UnexpectedEOF();
                            }
                            byte ch = _orig[_in];
                            if (ch == closeCh)
                            {
                                _openStack.RemoveAt(_openStack.Count - 1);
                                return ConsumeToken(Kind.ListClose, 1, 0);
                            }
                            if (ch == ',')
                            {
                                return ConsumeToken(Kind.Comma, 1, 0);
                            }
                            throw NewSyntaxError(UnexpectedFmt(ch));
                        }
                    }
                    break;
                }

                case Kind.MessageOpen:
                {
                    if (isEOF)
                    {
                        throw UnexpectedEOF();
                    }
                    (_, byte closeCh) = CurrentOpenKind();
                    byte ch = _orig[_in];
                    if (ch == closeCh)
                    {
                        _openStack.RemoveAt(_openStack.Count - 1);
                        return ConsumeToken(Kind.MessageClose, 1, 0);
                    }
                    if (ch == OtherCloseChar(closeCh))
                    {
                        throw NewSyntaxError(MismatchedFmt(ch));
                    }
                    return ParseFieldName();
                }

                case Kind.ListOpen:
                {
                    if (isEOF)
                    {
                        throw UnexpectedEOF();
                    }
                    byte ch = _orig[_in];
                    switch (ch)
                    {
                        case (byte)']':
                            _openStack.RemoveAt(_openStack.Count - 1);
                            return ConsumeToken(Kind.ListClose, 1, 0);
                        case (byte)'{' or (byte)'<':
                            _openStack.Add(ch);
                            return ConsumeToken(Kind.MessageOpen, 1, 0);
                        default:
                            return ParseScalar();
                    }
                }

                case Kind.Comma:
                case Kind.Semicolon:
                {
                    (Kind openKind, byte closeCh) = CurrentOpenKind();
                    switch (openKind)
                    {
                        case Kind.Invalid:
                            return isEOF ? ConsumeToken(Kind.EOF, 0, 0) : ParseFieldName();

                        case Kind.MessageOpen:
                        {
                            if (isEOF)
                            {
                                throw UnexpectedEOF();
                            }
                            byte ch = _orig[_in];
                            if (ch == closeCh)
                            {
                                _openStack.RemoveAt(_openStack.Count - 1);
                                return ConsumeToken(Kind.MessageClose, 1, 0);
                            }
                            if (ch == OtherCloseChar(closeCh))
                            {
                                throw NewSyntaxError(MismatchedFmt(ch));
                            }
                            return ParseFieldName();
                        }

                        case Kind.ListOpen when lastKind != Kind.Semicolon:
                        {
                            if (isEOF)
                            {
                                throw UnexpectedEOF();
                            }
                            byte ch = _orig[_in];
                            if (ch is (byte)'{' or (byte)'<')
                            {
                                _openStack.Add(ch);
                                return ConsumeToken(Kind.MessageOpen, 1, 0);
                            }
                            return ParseScalar();
                        }
                    }
                    break;
                }
            }
            (int line, int col) = Position(_in);
            throw new InvalidOperationException($"Decoder.parseNext: bug at handling line {line}:{col} with lastKind={lastKind}");
        }

        private static byte OtherCloseChar(byte c) => c switch
        {
            (byte)'}' => (byte)'>',
            (byte)'>' => (byte)'}',
            _ => 0xff,
        };

        private (Kind, byte) CurrentOpenKind()
        {
            if (_openStack.Count == 0)
            {
                return (Kind.Invalid, 0);
            }
            return _openStack[^1] switch
            {
                (byte)'{' => (Kind.MessageOpen, (byte)'}'),
                (byte)'<' => (Kind.MessageOpen, (byte)'>'),
                _ => (Kind.ListOpen, (byte)']'),
            };
        }

        private Token ParseFieldName()
        {
            Token tok = ParseFieldNameCore();
            if (_in < _orig.Length && _orig[_in] == ':')
            {
                Consume(1);
                tok.Attrs |= HasSeparator;
            }
            return tok;
        }

        private Token ParseFieldNameCore()
        {
            if (_orig[_in] == '[')
            {
                return ParseTypeName();
            }
            int size = ParseIdent(In, false);
            if (size > 0)
            {
                return ConsumeToken(Kind.Name, size, IdentName);
            }
            Number num = ParseNumber(In);
            if (num.Size > 0)
            {
                ReadOnlySpan<byte> numStr = NumString(num, In);
                string str = Latin(numStr);
                if (!num.Neg && num.Kind == NumDec && GoText.TryParseInt(numStr, 10, out _, 32))
                {
                    return ConsumeToken(Kind.Name, num.Size, FieldNumber);
                }
                throw NewSyntaxError($"invalid field number: {str}");
            }
            throw NewSyntaxError($"invalid field name: {ErrId(In)}");
        }

        private Token ParseTypeName()
        {
            int s = ConsumeAt(_in + 1, 0);
            if (s == _orig.Length)
            {
                throw UnexpectedEOF();
            }
            var name = new List<byte>();
            bool closed = false;
            while (s < _orig.Length && !closed)
            {
                byte c = _orig[s];
                if (c == ']')
                {
                    s++;
                    closed = true;
                }
                else if (c == '/' || IsTypeNameChar(c) || IsUrlExtraChar(c))
                {
                    name.Add(c);
                    s = ConsumeAt(s + 1, 0);
                }
                else if (c == '%')
                {
                    if (_orig.Length - s < 3 || !IsHexChar(_orig[s + 1]) || !IsHexChar(_orig[s + 2]))
                    {
                        throw ParseTypeNameError(s, 3);
                    }
                    name.Add(c);
                    name.Add(_orig[s + 1]);
                    name.Add(_orig[s + 2]);
                    s = ConsumeAt(s + 3, 0);
                }
                else
                {
                    throw ParseTypeNameError(s, 1);
                }
            }
            if (!closed)
            {
                throw UnexpectedEOF();
            }
            byte[] full = [.. name];
            ReadOnlySpan<byte> typeName = full;
            int slash = typeName.LastIndexOf((byte)'/');
            if (slash != -1)
            {
                ReadOnlySpan<byte> urlPrefix = typeName[..slash];
                typeName = typeName[(slash + 1)..];
                if (urlPrefix.Length > 0 && urlPrefix[0] == '/')
                {
                    throw ParseTypeNameError(s, 0);
                }
            }
            foreach (Range r in typeName.Split((byte)'.'))
            {
                if (typeName[r].IsEmpty)
                {
                    throw ParseTypeNameError(s, 0);
                }
            }
            foreach (byte c in typeName)
            {
                if (c == '%' || (c != '.' && IsUrlExtraChar(c)))
                {
                    throw ParseTypeNameError(s, 0);
                }
            }
            int startPos = _in;
            _in = s;
            Consume(0);
            return new Token { Kind = Kind.Name, Attrs = TypeName, Pos = startPos, RawLen = s - startPos, Str = full };
        }

        private TextError ParseTypeNameError(int s, int numUnconsumedChars) =>
            NewSyntaxError($"invalid type URL/extension field name: {Latin(_orig.AsSpan(_in, s - _in + Math.Min(numUnconsumedChars, _orig.Length - s)))}");

        private static bool IsHexChar(byte b) => b is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';

        private static bool IsTypeNameChar(byte b) =>
            b is (byte)'-' or (byte)'_' or >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';

        private static bool IsUrlExtraChar(byte b) =>
            b is (byte)'.' or (byte)'~' or (byte)'!' or (byte)'$' or (byte)'&' or (byte)'(' or (byte)')' or (byte)'*' or (byte)'+' or (byte)',' or (byte)';' or (byte)'=';

        private static int ParseIdent(ReadOnlySpan<byte> s, bool allowNeg)
        {
            int size = 0;
            if (s.IsEmpty)
            {
                return 0;
            }
            if (allowNeg && s[0] == '-')
            {
                s = s[1..];
                size++;
                if (s.IsEmpty)
                {
                    return 0;
                }
            }
            if (s[0] is (byte)'_' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z')
            {
                s = s[1..];
                size++;
            }
            else
            {
                return 0;
            }
            while (!s.IsEmpty && s[0] is (byte)'_' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9')
            {
                s = s[1..];
                size++;
            }
            if (!s.IsEmpty && !IsDelim(s[0]))
            {
                return 0;
            }
            return size;
        }

        private Token ParseScalar()
        {
            if (_orig[_in] is (byte)'"' or (byte)'\'')
            {
                return ParseStringValue();
            }
            int size = ParseIdent(In, true);
            if (size > 0)
            {
                return ConsumeToken(Kind.Scalar, size, LiteralValue);
            }
            Number num = ParseNumber(In);
            if (num.Size > 0)
            {
                byte numAttrs = num.Kind;
                if (num.Neg)
                {
                    numAttrs |= IsNegative;
                }
                var tok = new Token
                {
                    Kind = Kind.Scalar,
                    Attrs = NumberValue,
                    Pos = _in,
                    RawLen = num.Size,
                    Str = NumString(num, In).ToArray(),
                    NumAttrs = numAttrs,
                };
                Consume(num.Size);
                return tok;
            }
            throw NewSyntaxError($"invalid scalar value: {ErrId(In)}");
        }

        private Token ConsumeToken(Kind kind, int size, byte attrs)
        {
            var tok = new Token { Kind = kind, Attrs = attrs, Pos = _in, RawLen = size };
            Consume(size);
            return tok;
        }

        private void Consume(int n) => _in = ConsumeAt(_in, n);

        private int ConsumeAt(int i, int n)
        {
            i += n;
            while (i < _orig.Length)
            {
                switch (_orig[i])
                {
                    case (byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t':
                        i++;
                        break;
                    case (byte)'#':
                        int nl = _orig.AsSpan(i).IndexOf((byte)'\n');
                        i = nl >= 0 ? i + nl + 1 : _orig.Length;
                        break;
                    default:
                        return i;
                }
            }
            return i;
        }

        private static string ErrId(ReadOnlySpan<byte> seq)
        {
            const int maxLen = 32;
            for (int i = 0; i < seq.Length;)
            {
                if (i > maxLen)
                {
                    return Latin(seq[..i]) + "\u2026";
                }
                int size = DecodeRune(seq[i..], out int rv);
                if (rv > 0x80 || (rv != '/' && IsDelim((byte)rv)))
                {
                    if (i == 0)
                    {
                        i = size;
                    }
                    return Latin(seq[..i]);
                }
                i += size;
            }
            return Latin(seq);
        }

        private static bool IsDelim(byte c) =>
            !(c is (byte)'-' or (byte)'+' or (byte)'.' or (byte)'_' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9');

        // ------------------------------------------------------------ numbers

        private static ReadOnlySpan<byte> NumString(Number num, ReadOnlySpan<byte> data)
        {
            int strSize = num.Size;
            int last = num.Size - 1;
            if (num.Kind == NumFloat && (data[last] == 'f' || data[last] == 'F'))
            {
                strSize = last;
            }
            if (num.Neg && num.Sep > 0)
            {
                var str = new byte[strSize - num.Sep];
                str[0] = data[0];
                data[(num.Sep + 1)..strSize].CopyTo(str.AsSpan(1));
                return str;
            }
            return data[..strSize];
        }

        private static Number ParseNumber(ReadOnlySpan<byte> input)
        {
            byte kind = NumDec;
            int size = 0;
            bool neg = false;
            ReadOnlySpan<byte> s = input;
            if (s.IsEmpty)
            {
                return default;
            }
            int sep = 0;
            if (s[0] == '-')
            {
                neg = true;
                s = s[1..];
                size++;
                int lenBefore = s.Length;
                s = ConsumeSpan(s);
                sep = lenBefore - s.Length;
                size += sep;
                if (s.IsEmpty)
                {
                    return default;
                }
            }
            if (s[0] == '0')
            {
                if (s.Length > 1)
                {
                    if (s[1] is (byte)'x' or (byte)'X')
                    {
                        kind = NumHex;
                        int n = 2;
                        s = s[2..];
                        while (!s.IsEmpty && IsHexChar(s[0]))
                        {
                            s = s[1..];
                            n++;
                        }
                        if (n == 2)
                        {
                            return default;
                        }
                        size += n;
                    }
                    else if (s[1] is >= (byte)'0' and <= (byte)'7')
                    {
                        kind = NumOct;
                        int n = 2;
                        s = s[2..];
                        while (!s.IsEmpty && s[0] is >= (byte)'0' and <= (byte)'7')
                        {
                            s = s[1..];
                            n++;
                        }
                        size += n;
                    }
                    if ((kind & (NumHex | NumOct)) > 0)
                    {
                        if (!s.IsEmpty && !IsDelim(s[0]))
                        {
                            return default;
                        }
                        return new Number { Kind = kind, Neg = neg, Size = size, Sep = sep };
                    }
                }
                s = s[1..];
                size++;
            }
            else if (s[0] is >= (byte)'1' and <= (byte)'9')
            {
                int n = 1;
                s = s[1..];
                while (!s.IsEmpty && s[0] is >= (byte)'0' and <= (byte)'9')
                {
                    s = s[1..];
                    n++;
                }
                size += n;
            }
            else if (s[0] == '.')
            {
                kind = NumFloat;
            }
            else
            {
                return default;
            }
            if (!s.IsEmpty && s[0] == '.')
            {
                int n = 1;
                s = s[1..];
                if (s.IsEmpty && kind == NumFloat)
                {
                    return default;
                }
                while (!s.IsEmpty && s[0] is >= (byte)'0' and <= (byte)'9')
                {
                    s = s[1..];
                    n++;
                }
                size += n;
                kind = NumFloat;
            }
            if (s.Length >= 2 && s[0] is (byte)'e' or (byte)'E')
            {
                kind = NumFloat;
                s = s[1..];
                int n = 1;
                if (s[0] is (byte)'+' or (byte)'-')
                {
                    s = s[1..];
                    n++;
                    if (s.IsEmpty)
                    {
                        return default;
                    }
                }
                while (!s.IsEmpty && s[0] is >= (byte)'0' and <= (byte)'9')
                {
                    s = s[1..];
                    n++;
                }
                size += n;
            }
            if (!s.IsEmpty && s[0] is (byte)'f' or (byte)'F')
            {
                kind = NumFloat;
                s = s[1..];
                size++;
            }
            if (!s.IsEmpty && !IsDelim(s[0]))
            {
                return default;
            }
            return new Number { Kind = kind, Neg = neg, Size = size, Sep = sep };
        }

        private static ReadOnlySpan<byte> ConsumeSpan(ReadOnlySpan<byte> b)
        {
            while (!b.IsEmpty)
            {
                switch (b[0])
                {
                    case (byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t':
                        b = b[1..];
                        break;
                    case (byte)'#':
                        int i = b.IndexOf((byte)'\n');
                        b = i >= 0 ? b[(i + 1)..] : [];
                        break;
                    default:
                        return b;
                }
            }
            return b;
        }

        // ------------------------------------------------------------ strings

        private Token ParseStringValue()
        {
            int in0 = _in;
            var ss = new List<byte>();
            while (_in < _orig.Length && _orig[_in] is (byte)'"' or (byte)'\'')
            {
                ss.AddRange(ParseString());
            }
            return new Token { Kind = Kind.Scalar, Attrs = StringValue, Pos = in0, RawLen = _in - in0, Str = [.. ss] };
        }

        private static int IndexNeedEscape(ReadOnlySpan<byte> s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                byte c = s[i];
                if (c < ' ' || c == '"' || c == '\'' || c == '\\' || c >= 0x7f)
                {
                    return i;
                }
            }
            return s.Length;
        }

        private static string QuoteBytes(ReadOnlySpan<byte> b) => GoText.Quote(b);

        private List<byte> ParseString()
        {
            ReadOnlySpan<byte> input = In;
            if (input.IsEmpty)
            {
                throw UnexpectedEOF();
            }
            byte quote = input[0];
            input = input[1..];
            int i = IndexNeedEscape(input);
            var output = new List<byte>(input[..i].ToArray());
            input = input[i..];
            while (!input.IsEmpty)
            {
                int n = DecodeRune(input, out int r);
                if (r == 0xFFFD && n == 1)
                {
                    throw NewSyntaxError("invalid UTF-8 detected");
                }
                if (r == 0 || r == '\n')
                {
                    throw NewSyntaxError($"invalid character {QuoteRune(r)} in string");
                }
                if (r == quote)
                {
                    input = input[1..];
                    _in = ConsumeAt(_orig.Length - input.Length, 0);
                    return output;
                }
                if (r == '\\')
                {
                    if (input.Length < 2)
                    {
                        throw UnexpectedEOF();
                    }
                    byte e = input[1];
                    switch (e)
                    {
                        case (byte)'"' or (byte)'\'' or (byte)'\\' or (byte)'?':
                            output.Add(e);
                            input = input[2..];
                            break;
                        case (byte)'a':
                            output.Add(7);
                            input = input[2..];
                            break;
                        case (byte)'b':
                            output.Add(8);
                            input = input[2..];
                            break;
                        case (byte)'n':
                            output.Add((byte)'\n');
                            input = input[2..];
                            break;
                        case (byte)'r':
                            output.Add((byte)'\r');
                            input = input[2..];
                            break;
                        case (byte)'t':
                            output.Add((byte)'\t');
                            input = input[2..];
                            break;
                        case (byte)'v':
                            output.Add(11);
                            input = input[2..];
                            break;
                        case (byte)'f':
                            output.Add(12);
                            input = input[2..];
                            break;
                        case >= (byte)'0' and <= (byte)'7':
                        {
                            int k = 0;
                            while (1 + k < input.Length && input[1 + k] is >= (byte)'0' and <= (byte)'7')
                            {
                                k++;
                            }
                            k = Math.Min(k, 3);
                            if (!GoText.TryParseUint(input.Slice(1, k), 8, 8, out ulong v, out _))
                            {
                                throw NewSyntaxError($"invalid octal escape code {QuoteBytes(input[..(1 + k)])} in string");
                            }
                            output.Add((byte)v);
                            input = input[(1 + k)..];
                            break;
                        }
                        case (byte)'x':
                        {
                            int k = 0;
                            while (2 + k < input.Length && IsHexChar(input[2 + k]))
                            {
                                k++;
                            }
                            k = Math.Min(k, 2);
                            if (!GoText.TryParseUint(input.Slice(2, k), 16, 8, out ulong v, out _))
                            {
                                throw NewSyntaxError($"invalid hex escape code {QuoteBytes(input[..(2 + k)])} in string");
                            }
                            output.Add((byte)v);
                            input = input[(2 + k)..];
                            break;
                        }
                        case (byte)'u' or (byte)'U':
                        {
                            int k = e == 'U' ? 10 : 6;
                            if (input.Length < k)
                            {
                                throw UnexpectedEOF();
                            }
                            bool ok = GoText.TryParseUint(input[2..k], 16, 32, out ulong v, out _);
                            if (v > 0x10FFFF || !ok)
                            {
                                throw NewSyntaxError($"invalid Unicode escape code {QuoteBytes(input[..k])} in string");
                            }
                            input = input[k..];
                            int cp = (int)v;
                            if (cp is >= 0xD800 and < 0xE000)
                            {
                                if (input.Length < 6)
                                {
                                    throw UnexpectedEOF();
                                }
                                bool ok2 = GoText.TryParseUint(input[2..6], 16, 16, out ulong v2, out _);
                                // Go: utf16.DecodeRune.
                                int lo = (int)v2;
                                int dec = cp is >= 0xD800 and < 0xDC00 && lo is >= 0xDC00 and < 0xE000
                                    ? ((cp - 0xD800) << 10 | (lo - 0xDC00)) + 0x10000
                                    : 0xFFFD;
                                if (input[0] != '\\' || input[1] != 'u' || dec == 0xFFFD || !ok2)
                                {
                                    throw NewSyntaxError($"invalid Unicode escape code {QuoteBytes(input[..6])} in string");
                                }
                                input = input[6..];
                                cp = dec;
                            }
                            AppendRune(output, cp);
                            break;
                        }
                        default:
                            throw NewSyntaxError($"invalid escape code {QuoteBytes(input[..2])} in string");
                    }
                }
                else
                {
                    int j = IndexNeedEscape(input[n..]);
                    output.AddRange(input[..(n + j)].ToArray());
                    input = input[(n + j)..];
                }
            }
            throw UnexpectedEOF();
        }

        // Go: append(out, string(r)...); surrogate halves become U+FFFD.
        private static void AppendRune(List<byte> output, int cp)
        {
            if (cp is >= 0xD800 and < 0xE000)
            {
                cp = 0xFFFD;
            }
            Span<byte> buf = stackalloc byte[4];
            int n = new Rune(cp).EncodeToUtf8(buf);
            for (int k = 0; k < n; k++)
            {
                output.Add(buf[k]);
            }
        }

        // --------------------------------------------------- token accessors

        private static bool TokString(in Token t, out byte[] s)
        {
            s = t.Str ?? [];
            return t.Kind == Kind.Scalar && t.Attrs == StringValue;
        }

        private bool TokEnum(in Token t, out string s)
        {
            s = "";
            if (t.Kind != Kind.Scalar || t.Attrs != LiteralValue || (t.RawLen > 0 && _orig[t.Pos] == '-'))
            {
                return false;
            }
            s = Raw(t);
            return true;
        }

        private bool TokBool(in Token t, out bool b)
        {
            b = false;
            if (t.Kind != Kind.Scalar)
            {
                return false;
            }
            if (t.Attrs == LiteralValue)
            {
                switch (Raw(t))
                {
                    case "t" or "true" or "True":
                        b = true;
                        return true;
                    case "f" or "false" or "False":
                        return true;
                }
            }
            else if (t.Attrs == NumberValue && GoText.TryParseUint(t.Str!, 0, 64, out ulong n, out _))
            {
                if (n is 0 or 1)
                {
                    b = n == 1;
                    return true;
                }
            }
            return false;
        }

        private static bool TokUint(in Token t, int bits, out ulong v)
        {
            v = 0;
            if (t.Kind != Kind.Scalar || t.Attrs != NumberValue || (t.NumAttrs & IsNegative) > 0 || (t.NumAttrs & NumFloat) > 0)
            {
                return false;
            }
            return GoText.TryParseUint(t.Str!, 0, bits, out v, out _);
        }

        private static bool TokInt(in Token t, int bits, out long v)
        {
            v = 0;
            if (t.Kind != Kind.Scalar || t.Attrs != NumberValue || (t.NumAttrs & NumFloat) > 0)
            {
                return false;
            }
            return GoText.TryParseInt(t.Str!, 0, out v, bits);
        }

        private bool TokFloat(in Token t, out double v)
        {
            v = 0;
            if (t.Kind != Kind.Scalar)
            {
                return false;
            }
            if (t.Attrs == LiteralValue)
            {
                switch (Raw(t).ToLowerInvariant())
                {
                    case "nan":
                        v = double.NaN;
                        return true;
                    case "inf" or "infinity":
                        v = double.PositiveInfinity;
                        return true;
                    case "-inf" or "-infinity":
                        v = double.NegativeInfinity;
                        return true;
                }
            }
            else if (t.Attrs == NumberValue)
            {
                if (GoText.TryParseFloat(Latin(t.Str!), out v, out string? err))
                {
                    return true;
                }
                // Go accepts range errors, with the infinity ParseFloat returns.
                return err!.EndsWith("value out of range", StringComparison.Ordinal);
            }
            return false;
        }

        // ------------------------------------------------------------ decoder

        public void UnmarshalMessage(IMessage m, bool checkDelims)
        {
            MessageDescriptor md = m.Descriptor;
            if (md.FullName == "google.protobuf.Any")
            {
                UnmarshalAny(m, checkDelims);
                return;
            }
            if (checkDelims)
            {
                Token open = Read();
                if (open.Kind != Kind.MessageOpen)
                {
                    throw UnexpectedTokenError(open);
                }
            }
            var seenNums = new HashSet<int>();
            var seenOneofs = new HashSet<int>();
            HashSet<string>? reserved = null;
            while (true)
            {
                Token tok = Read();
                switch (tok.Kind)
                {
                    case Kind.Name:
                        break;
                    case Kind.EOF:
                        if (checkDelims)
                        {
                            throw UnexpectedEOF();
                        }
                        return;
                    default:
                        if (checkDelims && tok.Kind == Kind.MessageClose)
                        {
                            return;
                        }
                        throw UnexpectedTokenError(tok);
                }

                string name = "";
                FieldDescriptor? fd = null;
                bool isFieldNumberName = false;
                switch (tok.Attrs & ~HasSeparator)
                {
                    case IdentName:
                        name = Raw(tok);
                        fd = ByTextName(md, name);
                        break;
                    case TypeName:
                        // Extensions are not registered in C#.
                        break;
                    case FieldNumber:
                    {
                        isFieldNumberName = true;
                        GoText.TryParseInt(_orig.AsSpan(tok.Pos, tok.RawLen), 10, out long num, 32);
                        if (num < 1 || num > 536870911)
                        {
                            throw NewError(tok.Pos, $"invalid field number: {num}");
                        }
                        fd = md.FindFieldByNumber((int)num);
                        break;
                    }
                }

                // Handle unknown fields.
                if (fd is null)
                {
                    reserved ??= [.. md.ToProto().ReservedName];
                    if (reserved.Contains(name))
                    {
                        SkipValue();
                        continue;
                    }
                    throw NewError(tok.Pos, $"unknown field: {Raw(tok)}");
                }
                if (isFieldNumberName)
                {
                    throw NewError(tok.Pos, $"cannot specify field by number: {Raw(tok)}");
                }
                bool isMessage = fd.FieldType is FieldType.Message or FieldType.Group;
                if (fd.IsMap)
                {
                    UnmarshalMap(fd, (IDictionary)fd.Accessor.GetValue(m));
                }
                else if (fd.IsRepeated)
                {
                    if (!isMessage && (tok.Attrs & HasSeparator) == 0)
                    {
                        throw SyntaxError(tok.Pos, "missing field separator :");
                    }
                    UnmarshalList(fd, (IList)fd.Accessor.GetValue(m));
                }
                else
                {
                    if (!isMessage && (tok.Attrs & HasSeparator) == 0)
                    {
                        throw SyntaxError(tok.Pos, "missing field separator :");
                    }
                    // If field is a oneof, check if it has already been set.
                    if (fd.ContainingOneof is { } od)
                    {
                        if (!seenOneofs.Add(od.Index))
                        {
                            throw NewError(tok.Pos, $"error parsing {GoText.Quote(Raw(tok))}, oneof {od.FullName} is already set");
                        }
                    }
                    if (seenNums.Contains(fd.FieldNumber))
                    {
                        throw NewError(tok.Pos, $"non-repeated field {GoText.Quote(Raw(tok))} is repeated");
                    }
                    if (isMessage)
                    {
                        IMessage sub = fd.MessageType.Parser.ParseFrom(ByteString.Empty);
                        UnmarshalMessage(sub, checkDelims: true);
                        fd.Accessor.SetValue(m, sub);
                    }
                    else
                    {
                        fd.Accessor.SetValue(m, UnmarshalScalar(fd));
                    }
                    seenNums.Add(fd.FieldNumber);
                }
            }
        }

        private static FieldDescriptor? ByTextName(MessageDescriptor md, string name)
        {
            foreach (FieldDescriptor fd in md.Fields.InDeclarationOrder())
            {
                if (ProtoFields.TextName(fd) == name)
                {
                    return fd;
                }
            }
            return null;
        }

        private object UnmarshalScalar(FieldDescriptor fd)
        {
            Token tok = Read();
            if (tok.Kind != Kind.Scalar)
            {
                throw UnexpectedTokenError(tok);
            }
            switch (fd.FieldType)
            {
                case FieldType.Bool:
                    if (TokBool(tok, out bool b))
                    {
                        return b;
                    }
                    break;
                case FieldType.Int32 or FieldType.SInt32 or FieldType.SFixed32:
                    if (TokInt(tok, 32, out long i32))
                    {
                        return (int)i32;
                    }
                    break;
                case FieldType.Int64 or FieldType.SInt64 or FieldType.SFixed64:
                    if (TokInt(tok, 64, out long i64))
                    {
                        return i64;
                    }
                    break;
                case FieldType.UInt32 or FieldType.Fixed32:
                    if (TokUint(tok, 32, out ulong u32))
                    {
                        return (uint)u32;
                    }
                    break;
                case FieldType.UInt64 or FieldType.Fixed64:
                    if (TokUint(tok, 64, out ulong u64))
                    {
                        return u64;
                    }
                    break;
                case FieldType.Float:
                    if (TokFloat(tok, out double f32))
                    {
                        return (float)f32;
                    }
                    break;
                case FieldType.Double:
                    if (TokFloat(tok, out double f64))
                    {
                        return f64;
                    }
                    break;
                case FieldType.String:
                    if (TokString(tok, out byte[] s))
                    {
                        if (!System.Text.Unicode.Utf8.IsValid(s))
                        {
                            throw NewError(tok.Pos, "contains invalid UTF-8");
                        }
                        return Encoding.UTF8.GetString(s);
                    }
                    break;
                case FieldType.Bytes:
                    if (TokString(tok, out byte[] bs))
                    {
                        return ByteString.CopyFrom(bs);
                    }
                    break;
                case FieldType.Enum:
                {
                    if (TokEnum(tok, out string lit) && fd.EnumType.FindValueByName(lit) is { } ev)
                    {
                        return EnumValue(fd, ev.Number);
                    }
                    if (TokInt(tok, 32, out long num))
                    {
                        return EnumValue(fd, (int)num);
                    }
                    break;
                }
                default:
                    throw new InvalidOperationException($"invalid scalar kind {fd.FieldType}");
            }
            throw NewError(tok.Pos, $"invalid value for {KindName(fd.FieldType)} type: {Raw(tok)}");
        }

        private static object EnumValue(FieldDescriptor fd, int num) =>
            fd.EnumType.ClrType is { } t ? Enum.ToObject(t, num) : num;

        // Go: protoreflect.Kind.String.
        private static string KindName(FieldType t) => t switch
        {
            FieldType.SInt32 => "sint32",
            FieldType.SInt64 => "sint64",
            FieldType.SFixed32 => "sfixed32",
            FieldType.SFixed64 => "sfixed64",
            FieldType.UInt32 => "uint32",
            FieldType.UInt64 => "uint64",
            _ => t.ToString().ToLowerInvariant(),
        };

        private void UnmarshalList(FieldDescriptor fd, IList list)
        {
            Token tok = Peek();
            bool isMessage = fd.FieldType is FieldType.Message or FieldType.Group;
            if (tok.Kind == Kind.ListOpen)
            {
                Read();
                while (true)
                {
                    Token t = Peek();
                    if (t.Kind == Kind.ListClose)
                    {
                        Read();
                        return;
                    }
                    if (isMessage && t.Kind == Kind.MessageOpen)
                    {
                        IMessage sub = fd.MessageType.Parser.ParseFrom(ByteString.Empty);
                        UnmarshalMessage(sub, checkDelims: true);
                        list.Add(sub);
                    }
                    else if (!isMessage && t.Kind == Kind.Scalar)
                    {
                        list.Add(UnmarshalScalar(fd));
                    }
                    else
                    {
                        throw UnexpectedTokenError(t);
                    }
                }
            }
            if (isMessage && tok.Kind == Kind.MessageOpen)
            {
                IMessage sub = fd.MessageType.Parser.ParseFrom(ByteString.Empty);
                UnmarshalMessage(sub, checkDelims: true);
                list.Add(sub);
                return;
            }
            if (!isMessage && tok.Kind == Kind.Scalar)
            {
                list.Add(UnmarshalScalar(fd));
                return;
            }
            throw UnexpectedTokenError(tok);
        }

        private object UnmarshalMapValue(FieldDescriptor valueFd)
        {
            if (valueFd.FieldType is FieldType.Message or FieldType.Group)
            {
                IMessage sub = valueFd.MessageType.Parser.ParseFrom(ByteString.Empty);
                UnmarshalMessage(sub, checkDelims: true);
                return sub;
            }
            return UnmarshalScalar(valueFd);
        }

        private void UnmarshalMap(FieldDescriptor fd, IDictionary map)
        {
            Token tok = Read();
            switch (tok.Kind)
            {
                case Kind.MessageOpen:
                    UnmarshalMapEntry(fd, map);
                    return;
                case Kind.ListOpen:
                    while (true)
                    {
                        Token t = Read();
                        switch (t.Kind)
                        {
                            case Kind.ListClose:
                                return;
                            case Kind.MessageOpen:
                                UnmarshalMapEntry(fd, map);
                                break;
                            default:
                                throw UnexpectedTokenError(t);
                        }
                    }
                default:
                    throw UnexpectedTokenError(tok);
            }
        }

        private void UnmarshalMapEntry(FieldDescriptor fd, IDictionary map)
        {
            FieldDescriptor keyFd = fd.MessageType.FindFieldByNumber(1);
            FieldDescriptor valueFd = fd.MessageType.FindFieldByNumber(2);
            object? key = null;
            object? val = null;
            while (true)
            {
                Token tok = Read();
                if (tok.Kind == Kind.MessageClose)
                {
                    break;
                }
                if (tok.Kind != Kind.Name)
                {
                    throw UnexpectedTokenError(tok);
                }
                if ((tok.Attrs & ~HasSeparator) != IdentName)
                {
                    throw NewError(tok.Pos, $"unknown map entry field {GoText.Quote(Raw(tok))}");
                }
                string name = Raw(tok);
                switch (name)
                {
                    case "key":
                        if ((tok.Attrs & HasSeparator) == 0)
                        {
                            throw SyntaxError(tok.Pos, "missing field separator :");
                        }
                        if (key is not null)
                        {
                            throw NewError(tok.Pos, $"map entry {GoText.Quote(name)} cannot be repeated");
                        }
                        key = UnmarshalScalar(keyFd);
                        break;
                    case "value":
                        if (valueFd.FieldType is not (FieldType.Message or FieldType.Group) && (tok.Attrs & HasSeparator) == 0)
                        {
                            throw SyntaxError(tok.Pos, "missing field separator :");
                        }
                        if (val is not null)
                        {
                            throw NewError(tok.Pos, $"map entry {GoText.Quote(name)} cannot be repeated");
                        }
                        val = UnmarshalMapValue(valueFd);
                        break;
                    default:
                        throw NewError(tok.Pos, $"unknown map entry field {GoText.Quote(name)}");
                }
            }
            key ??= DefaultValue(keyFd);
            val ??= valueFd.FieldType is FieldType.Message or FieldType.Group
                ? valueFd.MessageType.Parser.ParseFrom(ByteString.Empty)
                : DefaultValue(valueFd);
            map[key] = val;
        }

        private static object DefaultValue(FieldDescriptor fd) => fd.FieldType switch
        {
            FieldType.Bool => false,
            FieldType.Int32 or FieldType.SInt32 or FieldType.SFixed32 => 0,
            FieldType.Int64 or FieldType.SInt64 or FieldType.SFixed64 => 0L,
            FieldType.UInt32 or FieldType.Fixed32 => 0U,
            FieldType.UInt64 or FieldType.Fixed64 => 0UL,
            FieldType.Float => 0f,
            FieldType.Double => 0d,
            FieldType.String => "",
            FieldType.Bytes => ByteString.Empty,
            FieldType.Enum => EnumValue(fd, 0),
            _ => throw new InvalidOperationException($"no default for {fd.FieldType}"),
        };

        private void UnmarshalAny(IMessage m, bool checkDelims)
        {
            string typeUrl = "";
            byte[] value = [];
            bool seenTypeUrl = false;
            bool seenValue = false;
            if (checkDelims)
            {
                Token open = Read();
                if (open.Kind != Kind.MessageOpen)
                {
                    throw UnexpectedTokenError(open);
                }
            }
            while (true)
            {
                Token tok = Read();
                if (tok.Kind != Kind.Name)
                {
                    if (checkDelims ? tok.Kind == Kind.MessageClose : tok.Kind == Kind.EOF)
                    {
                        break;
                    }
                    throw UnexpectedTokenError(tok);
                }
                switch (tok.Attrs & ~HasSeparator)
                {
                    case IdentName:
                    {
                        if ((tok.Attrs & HasSeparator) == 0)
                        {
                            throw SyntaxError(tok.Pos, "missing field separator :");
                        }
                        string name = Raw(tok);
                        if (name == "type_url")
                        {
                            if (seenTypeUrl)
                            {
                                throw NewError(tok.Pos, "duplicate google.protobuf.Any.type_url field");
                            }
                            Token v = Read();
                            if (!TokString(v, out byte[] s))
                            {
                                throw NewError(v.Pos, $"invalid google.protobuf.Any.type_url field value: {Raw(v)}");
                            }
                            typeUrl = Encoding.UTF8.GetString(s);
                            seenTypeUrl = true;
                        }
                        else if (name == "value")
                        {
                            if (seenValue)
                            {
                                throw NewError(tok.Pos, "duplicate google.protobuf.Any.value field");
                            }
                            Token v = Read();
                            if (!TokString(v, out byte[] s))
                            {
                                throw NewError(v.Pos, $"invalid google.protobuf.Any.value field value: {Raw(v)}");
                            }
                            value = s;
                            seenValue = true;
                        }
                        else
                        {
                            throw NewError(tok.Pos, $"invalid field name {GoText.Quote(Raw(tok))} in google.protobuf.Any message");
                        }
                        break;
                    }
                    case TypeName:
                        if (seenTypeUrl)
                        {
                            throw NewError(tok.Pos, "conflict with type_url field");
                        }
                        throw NewError(tok.Pos, $"unable to resolve message [{Latin(tok.Str!)}]: not found");
                    default:
                        throw NewError(tok.Pos, $"invalid field name {GoText.Quote(Raw(tok))} in google.protobuf.Any message");
                }
            }
            MessageDescriptor md = m.Descriptor;
            if (typeUrl.Length > 0)
            {
                md.FindFieldByNumber(1).Accessor.SetValue(m, typeUrl);
            }
            if (value.Length > 0)
            {
                md.FindFieldByNumber(2).Accessor.SetValue(m, ByteString.CopyFrom(value));
            }
        }

        private void SkipValue()
        {
            Token tok = Read();
            switch (tok.Kind)
            {
                case Kind.MessageOpen:
                    SkipMessageValue();
                    return;
                case Kind.ListOpen:
                    while (true)
                    {
                        Token t = Read();
                        switch (t.Kind)
                        {
                            case Kind.ListClose:
                                return;
                            case Kind.MessageOpen:
                                SkipMessageValue();
                                break;
                        }
                    }
            }
        }

        private void SkipMessageValue()
        {
            while (true)
            {
                Token tok = Read();
                switch (tok.Kind)
                {
                    case Kind.MessageClose:
                        return;
                    case Kind.Name:
                        SkipValue();
                        break;
                }
            }
        }
    }
}
