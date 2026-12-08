// A port of encoding/json's Decoder.Token and Decoder.More as Go 1.27
// builds them: the v1 API over encoding/json/jsontext (GOEXPERIMENT=jsonv2
// is the default). pkg/netbackend's NAT policy parser reads with them.
//
// Each call classifies the next token with jsontext's state machine. A
// token that jsontext rejects is the first syntax error of the input, so
// its text comes from GoJsonSyntax.Validate over the whole input. End of
// input follows the v1 adapter: Token reports io.EOF when only spaces,
// commas, and colons remain, and io.ErrUnexpectedEOF inside a token; More
// stores "unexpected end of JSON input" inside a container.

using Gvx.Errors;

namespace Gvx.Netbackend;

/// <summary>A json.Delim token.</summary>
internal sealed record JsonDelim(char C);

/// <summary>Decoder.Token and Decoder.More over a complete input.</summary>
internal ref struct JsonTokens(ReadOnlySpan<byte> data)
{
    // Phases of the innermost container.
    private const byte Open = 0;       // just after '{' or '[' (or the start of input)
    private const byte AfterName = 1;  // object: after a name, a ':' and a value follow
    private const byte AfterValue = 2; // after a value (top level, array element, or object member)

    private static readonly JsonDelim s_lbrace = new('{'), s_rbrace = new('}'), s_lbrack = new('['), s_rbrack = new(']');

    /// <summary>The token returned for numbers, true, false, and null.</summary>
    public static readonly object Scalar = new();

    private static readonly GoError s_unexpectedEnd = new(GoJsonSyntax.UnexpectedEnd);

    private readonly ReadOnlySpan<byte> _data = data;
    private int _pos;
    private GoError? _err;

    // Container kinds ('{' or '[') and the phase of each level; level 0 is the top.
    private List<(byte Kind, byte Phase)>? _stack;
    private byte _topPhase;

    private enum Next
    {
        Eof,
        Invalid,
        Token,
    }

    private readonly int Depth => _stack?.Count ?? 0;

    private readonly byte Kind => Depth == 0 ? (byte)0 : _stack![^1].Kind;

    private readonly byte Phase => Depth == 0 ? _topPhase : _stack![^1].Phase;

    private void SetPhase(byte phase)
    {
        if (Depth == 0)
        {
            _topPhase = phase;
        }
        else
        {
            _stack![^1] = (_stack[^1].Kind, phase);
        }
    }

    // The delimiter jsontext needs before a token of kind next (needDelim).
    private readonly byte NeedDelim(byte next)
    {
        if (Kind == '{' && Phase == AfterName)
        {
            return (byte)':';
        }
        return Depth > 0 && Phase != Open && next != '}' && next != ']' ? (byte)',' : (byte)0;
    }

    private static byte Normalize(byte c) => c is (byte)'-' or (>= (byte)'0' and <= (byte)'9') ? (byte)'0' : c;

    // An invalid character error after the v1 adapter's rewording.
    private readonly GoError InvalidChar(int pos, byte need)
    {
        string where = need switch
        {
            (byte)':' => "after object key",
            (byte)',' => Kind == '{' ? "after object key:value pair" : "after array element",
            _ => "looking for beginning of value",
        };
        return new GoError($"invalid character {GoText.QuoteRuneBytes(_data[pos..])} {where}");
    }

    // errMismatchDelim as wrapSyntacticError words it.
    private readonly GoError Mismatch(int pos) =>
        InvalidChar(pos, Depth > 0 && Phase != Open ? (byte)',' : (byte)0);

    // Classifies the next token: where it starts, after any delimiter, or
    // the error jsontext's ReadToken reports.
    private readonly Next Classify(bool delimOnly, out int start, out GoError? err)
    {
        err = null;
        int p = GoJsonSyntax.SkipSpace(_data, _pos);
        int first = p;
        start = p;
        if (p >= _data.Length)
        {
            return Next.Eof;
        }
        byte delim = 0;
        if (_data[p] is (byte)',' or (byte)':')
        {
            delim = _data[p];
            p = GoJsonSyntax.SkipSpace(_data, p + 1);
            start = p;
            if (p >= _data.Length)
            {
                // checkDelimBeforeIOError assumes a string comes next.
                byte needString = NeedDelim((byte)'"');
                if (needString != delim)
                {
                    err = InvalidChar(first, needString);
                    return Next.Invalid;
                }
                return Next.Eof;
            }
        }
        byte next = Normalize(_data[p]);
        byte need = NeedDelim(next);
        if (need != delim)
        {
            err = InvalidChar(first, need);
            return Next.Invalid;
        }
        if (delimOnly)
        {
            // PeekKind checks only the delimiter.
            return Next.Token;
        }
        bool needName = Kind == '{' && Phase != AfterName;
        switch (next)
        {
            case (byte)'"':
            case (byte)'t':
            case (byte)'f':
            case (byte)'n':
            case (byte)'0':
                // ReadToken checks a scalar's text before its place.
                return Next.Token;
            case (byte)'{':
            case (byte)'[':
                if (needName)
                {
                    err = new GoError("object member name must be a string");
                    return Next.Invalid;
                }
                return Next.Token;
            case (byte)'}':
                if (Kind != '{')
                {
                    err = Mismatch(p);
                    return Next.Invalid;
                }
                if (Phase == AfterName)
                {
                    err = new GoError("missing value after object key");
                    return Next.Invalid;
                }
                return Next.Token;
            case (byte)']':
                if (Kind != '[')
                {
                    err = Mismatch(p);
                    return Next.Invalid;
                }
                return Next.Token;
            default:
                err = InvalidChar(p, 0);
                return Next.Invalid;
        }
    }

    /// <summary>Decoder.More.</summary>
    public bool More()
    {
        if (_err is not null)
        {
            return _err != GoError.EOF;
        }
        switch (Classify(true, out int start, out GoError? err))
        {
            case Next.Eof:
                _err = Depth == 0 ? GoError.EOF : s_unexpectedEnd;
                return _err != GoError.EOF;
            case Next.Invalid:
                _err = err;
                return true;
            default:
                return _data[start] is not ((byte)']' or (byte)'}');
        }
    }

    /// <summary>Decoder.Token: a JsonDelim, a string, or <see cref="Scalar"/>.</summary>
    public GoError? Token(out object? token)
    {
        token = null;
        if (_err is not null)
        {
            return _err;
        }
        switch (Classify(false, out int p, out GoError? cerr))
        {
            case Next.Eof:
                return GoError.EOF;
            case Next.Invalid:
                return cerr;
        }
        byte c = _data[p];
        switch (c)
        {
            case (byte)'{':
            case (byte)'[':
                (_stack ??= []).Add((c, Open));
                _pos = p + 1;
                token = c == '{' ? s_lbrace : s_lbrack;
                return null;
            case (byte)'}':
            case (byte)']':
                _stack!.RemoveAt(_stack.Count - 1);
                SetPhase(AfterValue);
                _pos = p + 1;
                token = c == '}' ? s_rbrace : s_rbrack;
                return null;
        }
        string? err = GoJsonSyntax.Validate(_data[p..], allowTrailing: true, out int n);
        if (err is not null)
        {
            return err == GoJsonSyntax.UnexpectedEnd ? GoError.ErrUnexpectedEOF : new GoError(err);
        }
        if (c != '"' && Kind == '{' && Phase != AfterName)
        {
            return new GoError("object member name must be a string");
        }
        int end = p + n;
        while (end > p && GoJsonSyntax.IsSpace(_data[end - 1]))
        {
            end--;
        }
        _pos = end;
        token = c == '"' ? GoJsonSyntax.Unquote(_data[p..end]) : Scalar;
        SetPhase(Kind == '{' && Phase != AfterName ? AfterName : AfterValue);
        return null;
    }
}
