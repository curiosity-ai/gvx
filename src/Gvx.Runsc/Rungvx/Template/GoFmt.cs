// The parts of Go's fmt package (fmt/print.go, fmt/format.go) that the
// template builtins print, printf, and println reach, over template values.
// Pointers inside values print GoSyntax.FakeAddress, as GoSyntax does.

using System.Collections;
using System.Globalization;
using System.Numerics;
using System.Text;
using Gvx.Specs;
using Gvx.Time;

namespace Gvx.Rungvx.Template;

internal static class GoFmt
{
    private struct Spec
    {
        public bool Plus;
        public bool Minus;
        public bool Sharp;
        public bool Space;
        public bool Zero;
        public bool PlusV;
        public bool SharpV;
        public int Wid;
        public int Prec;
        public bool HasWid;
        public bool HasPrec;
    }

    /// <summary>fmt.Sprint.</summary>
    public static string Sprint(IReadOnlyList<TV> args)
    {
        var sb = new StringBuilder();
        bool prevString = false;
        for (int i = 0; i < args.Count; i++)
        {
            bool isString = args[i].IsValid && args[i].T!.Kind == GoKind.String;
            if (i > 0 && !isString && !prevString)
            {
                sb.Append(' ');
            }
            PrintArg(sb, args[i], 'v', default, 0);
            prevString = isString;
        }
        return sb.ToString();
    }

    /// <summary>fmt.Sprintln.</summary>
    public static string Sprintln(IReadOnlyList<TV> args)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < args.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            PrintArg(sb, args[i], 'v', default, 0);
        }
        return sb.Append('\n').ToString();
    }

    /// <summary>fmt.Sprintf.</summary>
    public static string Sprintf(string format, IReadOnlyList<TV> args)
    {
        var sb = new StringBuilder();
        int argNum = 0;
        int end = format.Length;
        int i = 0;
        while (i < end)
        {
            int lasti = i;
            while (i < end && format[i] != '%')
            {
                i++;
            }
            if (i > lasti)
            {
                sb.Append(format, lasti, i - lasti);
            }
            if (i >= end)
            {
                break;
            }
            i++;
            var sp = default(Spec);
            for (; i < end; i++)
            {
                char c = format[i];
                if (c == '#')
                {
                    sp.Sharp = true;
                }
                else if (c == '0')
                {
                    sp.Zero = true;
                }
                else if (c == '+')
                {
                    sp.Plus = true;
                }
                else if (c == '-')
                {
                    sp.Minus = true;
                }
                else if (c == ' ')
                {
                    sp.Space = true;
                }
                else
                {
                    break;
                }
            }
            if (i < end && format[i] == '*')
            {
                i++;
                if (argNum < args.Count && args[argNum].IsValid && args[argNum].T!.Kind == GoKind.Int)
                {
                    long w = args[argNum].AsInt();
                    sp.HasWid = true;
                    if (w < 0)
                    {
                        sp.Minus = true;
                        w = -w;
                    }
                    sp.Wid = (int)w;
                }
                else
                {
                    sb.Append("%!(BADWIDTH)");
                }
                argNum++;
            }
            else
            {
                (sp.Wid, sp.HasWid, i) = ParseNum(format, i);
            }
            if (i + 1 <= end && i < end && format[i] == '.')
            {
                i++;
                if (i < end && format[i] == '*')
                {
                    i++;
                    if (argNum < args.Count && args[argNum].IsValid && args[argNum].T!.Kind == GoKind.Int)
                    {
                        long p = args[argNum].AsInt();
                        sp.HasPrec = p >= 0;
                        sp.Prec = (int)Math.Max(p, 0);
                    }
                    else
                    {
                        sb.Append("%!(BADPREC)");
                    }
                    argNum++;
                }
                else
                {
                    (sp.Prec, sp.HasPrec, i) = ParseNum(format, i);
                    sp.HasPrec = true;
                }
            }
            if (!sp.Minus && sp.Zero)
            {
                // Zero padding is allowed only to the left.
            }
            else if (sp.Minus)
            {
                sp.Zero = false;
            }
            if (i >= end)
            {
                sb.Append("%!(NOVERB)");
                break;
            }
            Rune.DecodeFromUtf16(format.AsSpan(i), out Rune verbRune, out int size);
            int verb = verbRune.Value;
            i += size;
            if (verb == '%')
            {
                sb.Append('%');
                continue;
            }
            if (argNum >= args.Count)
            {
                sb.Append("%!").Append(char.ConvertFromUtf32(verb)).Append("(MISSING)");
                continue;
            }
            if (verb == 'w')
            {
                verb = 'v';
            }
            if (verb == 'v')
            {
                if (sp.Sharp)
                {
                    sp.Sharp = false;
                    sp.SharpV = true;
                }
                if (sp.Plus)
                {
                    sp.Plus = false;
                    sp.PlusV = true;
                }
            }
            PrintArg(sb, args[argNum], verb, sp, 0);
            argNum++;
        }
        if (argNum < args.Count)
        {
            sb.Append("%!(EXTRA ");
            for (int k = argNum; k < args.Count; k++)
            {
                if (k > argNum)
                {
                    sb.Append(", ");
                }
                TV a = args[k];
                if (!a.IsValid)
                {
                    sb.Append("<nil>");
                }
                else
                {
                    sb.Append(a.T!.Name).Append('=');
                    PrintArg(sb, a, 'v', default, 0);
                }
            }
            sb.Append(')');
        }
        return sb.ToString();
    }

    private static (int Num, bool IsNum, int NewI) ParseNum(string s, int start)
    {
        int num = 0;
        bool isnum = false;
        int i = start;
        while (i < s.Length && s[i] >= '0' && s[i] <= '9')
        {
            if (num > 1_000_000)
            {
                return (0, false, s.Length);
            }
            num = (num * 10) + (s[i] - '0');
            isnum = true;
            i++;
        }
        return (num, isnum, i);
    }

    private static void PrintArg(StringBuilder sb, TV arg, int verb, Spec sp, int depth)
    {
        if (!arg.IsValid)
        {
            if (verb is 'T' or 'v')
            {
                Pad(sb, "<nil>", sp);
            }
            else
            {
                BadVerb(sb, arg, verb);
            }
            return;
        }
        if (verb == 'T')
        {
            Pad(sb, arg.T!.Name, sp);
            return;
        }
        PrintValue(sb, arg, verb, sp, depth);
    }

    private static void PrintValue(StringBuilder sb, TV v, int verb, Spec sp, int depth)
    {
        GoType t = v.T!;
        switch (t.Kind)
        {
            case GoKind.Bool:
                if (verb is 't' or 'v')
                {
                    Pad(sb, (bool)v.V! ? "true" : "false", sp);
                }
                else
                {
                    BadVerb(sb, v, verb);
                }
                return;
            case GoKind.Int:
                FmtInteger(sb, v, (ulong)v.AsInt(), v.AsInt() < 0, verb, sp);
                return;
            case GoKind.Uint:
                FmtInteger(sb, v, v.AsUint(), false, verb, sp);
                return;
            case GoKind.Float:
                FmtFloat(sb, v, v.AsFloat(), verb, sp);
                return;
            case GoKind.Complex:
                if (verb is 'v' or 'b' or 'g' or 'G' or 'x' or 'X' or 'f' or 'F' or 'e' or 'E')
                {
                    Complex c = v.AsComplex();
                    var inner = new StringBuilder();
                    Spec s2 = sp;
                    s2.HasWid = false;
                    s2.Wid = 0;
                    FmtFloat(inner, new TV(TV.Float64Type, c.Real), c.Real, verb, s2);
                    s2.Plus = true;
                    FmtFloat(inner, new TV(TV.Float64Type, c.Imaginary), c.Imaginary, verb, s2);
                    sb.Append('(').Append(inner).Append("i)");
                }
                else
                {
                    BadVerb(sb, v, verb);
                }
                return;
            case GoKind.String:
                FmtString(sb, v, (string)v.V!, verb, sp);
                return;
            case GoKind.Time:
                // time.Time is a fmt.Stringer.
                if (verb is 'v' or 's' or 'x' or 'X' or 'q')
                {
                    FmtString(sb, TV.Str(""), ((GoTime)v.V!).GoString(), verb == 'v' ? 's' : verb, sp);
                }
                else
                {
                    BadVerb(sb, v, verb);
                }
                return;
            case GoKind.Bytes:
            case GoKind.Raw:
                if (verb is 's' or 'q' or 'x' or 'X')
                {
                    FmtString(sb, TV.Str(""), Encoding.UTF8.GetString((byte[]?)v.V ?? []), verb, sp);
                    return;
                }
                sb.Append('[');
                byte[] bytes = (byte[]?)v.V ?? [];
                for (int i = 0; i < bytes.Length; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(' ');
                    }
                    FmtInteger(sb, new TV(TV.Uint64Type, (ulong)bytes[i]), bytes[i], false, verb, sp);
                }
                sb.Append(']');
                return;
            case GoKind.Any:
                if (v.V is null)
                {
                    Pad(sb, "<nil>", sp);
                    return;
                }
                PrintValue(sb, TV.FromAny(v.V), verb, sp, depth + 1);
                return;
            case GoKind.Ptr:
            {
                if (depth == 0 && v.V is not null && ((GoPtr)t).Elem.Kind is GoKind.Struct or GoKind.Slice or GoKind.Map)
                {
                    sb.Append('&');
                    PrintValue(sb, new TV(((GoPtr)t).Elem, v.V), verb, sp, depth + 1);
                    return;
                }
                if (v.V is null)
                {
                    Pad(sb, "<nil>", sp);
                    return;
                }
                if (verb is 'v' or 'p')
                {
                    Pad(sb, GoSyntax.FakeAddress, sp);
                    return;
                }
                BadVerb(sb, v, verb);
                return;
            }
            case GoKind.Slice:
            {
                if (verb == 's' && ((GoSlice)t).Elem is GoScalar { Kind: GoKind.Uint, Bits: 8 })
                {
                    goto case GoKind.Bytes;
                }
                sb.Append('[');
                var l = (IList?)v.V;
                if (l is not null)
                {
                    GoType elem = ((GoSlice)t).Elem;
                    for (int i = 0; i < l.Count; i++)
                    {
                        if (i > 0)
                        {
                            sb.Append(' ');
                        }
                        PrintValue(sb, new TV(elem, l[i]), verb, sp, depth + 1);
                    }
                }
                sb.Append(']');
                return;
            }
            case GoKind.Map:
            {
                sb.Append("map[");
                var m = (IDictionary?)v.V;
                if (m is not null)
                {
                    GoType elem = ((GoMap)t).Elem;
                    var keys = new List<string>();
                    foreach (object k in m.Keys)
                    {
                        keys.Add((string)k);
                    }
                    keys.Sort(GoText.CompareUtf8);
                    for (int i = 0; i < keys.Count; i++)
                    {
                        if (i > 0)
                        {
                            sb.Append(' ');
                        }
                        PrintValue(sb, TV.Str(keys[i]), verb, sp, depth + 1);
                        sb.Append(':');
                        PrintValue(sb, new TV(elem, m[keys[i]]), verb, sp, depth + 1);
                    }
                }
                sb.Append(']');
                return;
            }
            case GoKind.Struct:
            {
                var st = (GoStructType)t;
                sb.Append('{');
                bool first = true;
                foreach (GoField f in st.Fields)
                {
                    if (!first)
                    {
                        sb.Append(' ');
                    }
                    first = false;
                    if (sp.PlusV)
                    {
                        sb.Append(f.GoName).Append(':');
                    }
                    PrintValue(sb, new TV(f.Type, f.Get(v.V!)), verb, sp, depth + 1);
                }
                sb.Append('}');
                return;
            }
            default:
                BadVerb(sb, v, verb);
                return;
        }
    }

    private static void BadVerb(StringBuilder sb, TV v, int verb)
    {
        sb.Append("%!").Append(char.ConvertFromUtf32(verb)).Append('(');
        if (!v.IsValid)
        {
            sb.Append("<nil>");
        }
        else
        {
            sb.Append(v.T!.Name).Append('=');
            PrintArg(sb, v, 'v', default, 0);
        }
        sb.Append(')');
    }

    private static void Pad(StringBuilder sb, string s, Spec sp)
    {
        if (!sp.HasWid || sp.Wid == 0)
        {
            sb.Append(s);
            return;
        }
        int width = GoText.RuneCount(s);
        int pad = sp.Wid - width;
        if (pad <= 0)
        {
            sb.Append(s);
            return;
        }
        if (sp.Minus)
        {
            sb.Append(s).Append(' ', pad);
        }
        else
        {
            sb.Append(sp.Zero ? '0' : ' ', pad).Append(s);
        }
    }

    private static void FmtString(StringBuilder sb, TV v, string s, int verb, Spec sp)
    {
        switch (verb)
        {
            case 'v':
                if (sp.SharpV)
                {
                    Pad(sb, GoText.Quote(s), sp);
                    return;
                }
                goto case 's';
            case 's':
                Pad(sb, Truncate(s, sp), sp);
                return;
            case 'q':
                Pad(sb, sp.HasPrec ? GoText.Quote(Encoding.UTF8.GetBytes(s), sp.Prec) : GoText.Quote(s), sp);
                return;
            case 'x':
            case 'X':
            {
                byte[] b = Encoding.UTF8.GetBytes(Truncate(s, sp));
                var h = new StringBuilder();
                for (int i = 0; i < b.Length; i++)
                {
                    if (sp.Space && i > 0)
                    {
                        h.Append(' ');
                    }
                    if (sp.Sharp && (sp.Space || i == 0))
                    {
                        h.Append(verb == 'x' ? "0x" : "0X");
                    }
                    h.Append(b[i].ToString(verb == 'x' ? "x2" : "X2", CultureInfo.InvariantCulture));
                }
                Pad(sb, h.ToString(), sp);
                return;
            }
            default:
                BadVerb(sb, v, verb);
                return;
        }
    }

    private static string Truncate(string s, Spec sp)
    {
        if (!sp.HasPrec)
        {
            return s;
        }
        int n = 0;
        int idx = 0;
        foreach (Rune r in s.EnumerateRunes())
        {
            if (n == sp.Prec)
            {
                return s[..idx];
            }
            n++;
            idx += r.Utf16SequenceLength;
        }
        return s;
    }

    private static void FmtInteger(StringBuilder sb, TV v, ulong u, bool neg, int verb, Spec sp)
    {
        string digits;
        string prefix = "";
        ulong mag = neg ? (ulong)-(long)u : u;
        switch (verb)
        {
            case 'v':
            case 'd':
                digits = mag.ToString(CultureInfo.InvariantCulture);
                break;
            case 'b':
                digits = Convert.ToString((long)mag, 2);
                if (mag > long.MaxValue)
                {
                    digits = "1" + Convert.ToString((long)(mag & long.MaxValue), 2).PadLeft(63, '0');
                }
                if (sp.Sharp)
                {
                    prefix = "0b";
                }
                break;
            case 'o':
            case 'O':
                digits = ToOctal(mag);
                if (verb == 'O')
                {
                    prefix = "0o";
                }
                else if (sp.Sharp && digits != "0")
                {
                    prefix = "0";
                }
                break;
            case 'x':
                digits = mag.ToString("x", CultureInfo.InvariantCulture);
                if (sp.Sharp)
                {
                    prefix = "0x";
                }
                break;
            case 'X':
                digits = mag.ToString("X", CultureInfo.InvariantCulture);
                if (sp.Sharp)
                {
                    prefix = "0X";
                }
                break;
            case 'c':
                Pad(sb, RuneString((long)u), sp);
                return;
            case 'q':
            {
                long r = (long)u;
                int rr = r is >= 0 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF) ? (int)r : 0xFFFD;
                Pad(sb, GoText.QuoteRune(rr), sp);
                return;
            }
            case 'U':
            {
                string s = "U+" + u.ToString("X4", CultureInfo.InvariantCulture);
                if (sp.Sharp && u <= 0x10FFFF && GoText.IsPrint((int)u))
                {
                    s += " '" + char.ConvertFromUtf32((int)u) + "'";
                }
                Pad(sb, s, sp);
                return;
            }
            default:
                BadVerb(sb, v, verb);
                return;
        }
        if (sp.HasPrec)
        {
            if (sp.Prec == 0 && mag == 0)
            {
                digits = "";
            }
            else if (digits.Length < sp.Prec)
            {
                digits = digits.PadLeft(sp.Prec, '0');
            }
        }
        string sign = neg ? "-" : sp.Plus ? "+" : sp.Space ? " " : "";
        string body = prefix + digits;
        if (sp.Zero && sp.HasWid && !sp.HasPrec && !sp.Minus)
        {
            int pad = sp.Wid - sign.Length - body.Length;
            if (pad > 0)
            {
                body = new string('0', pad) + body;
            }
            sb.Append(sign).Append(body);
            return;
        }
        Spec s3 = sp;
        s3.Zero = false;
        Pad(sb, sign + body, s3);
    }

    private static string ToOctal(ulong v)
    {
        if (v == 0)
        {
            return "0";
        }
        var sb = new StringBuilder();
        while (v != 0)
        {
            sb.Insert(0, (char)('0' + (int)(v & 7)));
            v >>= 3;
        }
        return sb.ToString();
    }

    private static string RuneString(long r) =>
        r is >= 0 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF) ? char.ConvertFromUtf32((int)r) : "\uFFFD";

    private static void FmtFloat(StringBuilder sb, TV v, double f, int verb, Spec sp)
    {
        char fmt;
        int prec = sp.HasPrec ? sp.Prec : -1;
        switch (verb)
        {
            case 'v':
                fmt = 'g';
                break;
            case 'b' or 'g' or 'G' or 'x' or 'X':
                fmt = (char)verb;
                break;
            case 'f' or 'F':
                fmt = 'f';
                if (prec < 0)
                {
                    prec = 6;
                }
                break;
            case 'e' or 'E':
                fmt = (char)verb;
                if (prec < 0)
                {
                    prec = 6;
                }
                break;
            default:
                BadVerb(sb, v, verb);
                return;
        }
        string num = prec < 0 ? GoText.FormatFloat(f, fmt, 64) : FormatPrec(f, fmt, prec);
        if (num.Length > 0 && num[0] != '-' && num[0] != '+')
        {
            num = (sp.Plus ? "+" : sp.Space ? " " : "") + num;
        }
        else if (num.Length > 0 && num[0] == '+' && !sp.Plus)
        {
            num = (sp.Space ? " " : "") + num[1..];
        }
        if (double.IsInfinity(f) || double.IsNaN(f))
        {
            Spec s4 = sp;
            s4.Zero = false;
            Pad(sb, num, s4);
            return;
        }
        if (sp.Zero && sp.HasWid && !sp.Minus && num.Length < sp.Wid)
        {
            int signLen = num[0] is '-' or '+' or ' ' ? 1 : 0;
            sb.Append(num, 0, signLen).Append('0', sp.Wid - num.Length).Append(num, signLen, num.Length - signLen);
            return;
        }
        Pad(sb, num, sp);
    }

    private static string FormatPrec(double f, char fmt, int prec)
    {
        if (fmt == 'f')
        {
            return GoText.FormatFixed(f, prec);
        }
        string spec = (fmt is 'e' or 'E' ? "E" : "G") + prec.ToString(CultureInfo.InvariantCulture);
        if (fmt is 'e' or 'E')
        {
            string s = f.ToString((fmt == 'e' ? "e" : "E") + prec.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            // .NET writes three exponent digits; Go writes at least two.
            int ei = s.IndexOfAny(['e', 'E']);
            string mant = s[..(ei + 2)];
            string exp = s[(ei + 2)..].TrimStart('0');
            return mant + exp.PadLeft(2, '0');
        }
        return f.ToString(spec, CultureInfo.InvariantCulture);
    }
}
