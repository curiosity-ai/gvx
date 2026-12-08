// Port of runsc/flag/flag.go, which aliases Go's standard flag package. The
// port carries the parts of Go's flag/flag.go that runsc/flag exposes.

using System.Globalization;
using System.Text;

namespace Gvx.Runsc;

/// <summary>What Parse does on an error (Go <c>flag.ErrorHandling</c>).</summary>
public enum ErrorHandling
{
    /// <summary>Return the error.</summary>
    ContinueOnError,

    /// <summary>Exit with status 2, or 0 for -help.</summary>
    ExitOnError,

    /// <summary>Throw the error.</summary>
    PanicOnError,
}

/// <summary>A parse error with Go's message (Go's errors from flag.Parse).</summary>
public sealed class FlagException(string message) : Exception(message);

/// <summary>
/// One flag (Go <c>flag.Flag</c>). The static members are the package-level
/// functions of runsc/flag, which work on <see cref="CommandLine"/>.
/// </summary>
public sealed class Flag(string name, string usage, Flag.IValue value, string defValue)
{
    /// <summary>The value of a flag (Go <c>flag.Value</c>).</summary>
    public interface IValue
    {
        /// <summary>The text form of the value.</summary>
        string String();

        /// <summary>Sets the value from text; returns null or the error.</summary>
        Exception? Set(string s);
    }

    /// <summary>A value that exposes its contents (Go <c>flag.Getter</c>).</summary>
    public interface IGetter : IValue
    {
        object? Get();
    }

    /// <summary>A value that takes no argument when true (Go's boolFlag).</summary>
    public interface IBoolFlag : IValue
    {
        bool IsBoolFlag();
    }

    /// <summary>
    /// Supplies the String of the zero value of the type. Go builds a zero
    /// value with reflection; values without this interface count as "".
    /// </summary>
    public interface IZeroString
    {
        string ZeroString();
    }

    /// <summary>The flag name, without dashes.</summary>
    public string Name { get; } = name;

    /// <summary>The help message.</summary>
    public string Usage { get; } = usage;

    /// <summary>The value as set.</summary>
    public IValue Value { get; } = value;

    /// <summary>The default value as text.</summary>
    public string DefValue { get; } = defValue;

    /// <summary>The error that -help or -h returns when undefined (Go <c>flag.ErrHelp</c>).</summary>
    public static readonly FlagException ErrHelp = new("flag: help requested");

    private static readonly Lazy<FlagSet> s_commandLine = new(() =>
        new FlagSet(Environment.GetCommandLineArgs() is [var a0, ..] ? a0 : "", ErrorHandling.ExitOnError));

    /// <summary>The default flag set, parsed from the process arguments.</summary>
    public static FlagSet CommandLine => s_commandLine.Value;

    /// <summary>Creates a flag set (Go <c>flag.NewFlagSet</c>).</summary>
    public static FlagSet NewFlagSet(string name, ErrorHandling errorHandling) => new(name, errorHandling);

    /// <summary>ContinueOnError, as runsc/flag exports it.</summary>
    public const ErrorHandling ContinueOnError = ErrorHandling.ContinueOnError;

    public static BoolValue Bool(string name, bool value, string usage) => CommandLine.Bool(name, value, usage);

    public static void BoolVar(BoolValue p, string name, bool value, string usage) => CommandLine.BoolVar(p, name, value, usage);

    public static DurationValue Duration(string name, long value, string usage) => CommandLine.Duration(name, value, usage);

    public static Float64Value Float64(string name, double value, string usage) => CommandLine.Float64(name, value, usage);

    public static IntValue Int(string name, long value, string usage) => CommandLine.Int(name, value, usage);

    public static Int64Value Int64(string name, long value, string usage) => CommandLine.Int64(name, value, usage);

    public static Flag? Lookup(string name) => CommandLine.Lookup(name);

    /// <summary>Parses the process arguments after the program name into CommandLine.</summary>
    public static void Parse() => CommandLine.Parse(Environment.GetCommandLineArgs().Skip(1).ToArray());

    public static StringValue String(string name, string value, string usage) => CommandLine.String(name, value, usage);

    public static void StringVar(StringValue p, string name, string value, string usage) => CommandLine.StringVar(p, name, value, usage);

    public static UintValue Uint(string name, ulong value, string usage) => CommandLine.Uint(name, value, usage);

    public static Uint64Value Uint64(string name, ulong value, string usage) => CommandLine.Uint64(name, value, usage);

    public static void Var(IValue value, string name, string usage) => CommandLine.Var(value, name, usage);

    /// <summary>Returns the underlying object of a value (Go <c>flag.Get</c>); throws if it is no getter.</summary>
    public static object? Get(IValue v) => ((IGetter)v).Get();

    /// <summary>
    /// Returns the back-quoted name in the usage and the usage without the
    /// quotes, or a name from the value type (Go <c>flag.UnquoteUsage</c>).
    /// </summary>
    public static (string Name, string Usage) UnquoteUsage(Flag flag)
    {
        string usage = flag.Usage;
        int i = usage.IndexOf('`');
        if (i >= 0)
        {
            int j = usage.IndexOf('`', i + 1);
            if (j >= 0)
            {
                string n = usage[(i + 1)..j];
                return (n, usage[..i] + n + usage[(j + 1)..]);
            }
        }
        string name = flag.Value switch
        {
            IBoolFlag b => b.IsBoolFlag() ? "" : "value",
            DurationValue => "duration",
            Float64Value => "float",
            IntValue or Int64Value => "int",
            StringValue => "string",
            UintValue or Uint64Value => "uint",
            _ => "value",
        };
        return (name, usage);
    }
}

/// <summary>A set of defined flags (Go <c>flag.FlagSet</c>).</summary>
public sealed class FlagSet
{
    private readonly Dictionary<string, Flag> _formal = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Flag> _actual = new(StringComparer.Ordinal);
    private readonly HashSet<string> _undef = new(StringComparer.Ordinal);
    private string[] _args = [];
    private bool _parsed;
    private TextWriter? _output;

    /// <summary>Creates a flag set (Go <c>flag.NewFlagSet</c>).</summary>
    public FlagSet(string name, ErrorHandling errorHandling)
    {
        Name = name;
        ErrorHandling = errorHandling;
        Usage = DefaultUsage;
    }

    /// <summary>The name of the set.</summary>
    public string Name { get; private set; }

    /// <summary>The error handling of Parse.</summary>
    public ErrorHandling ErrorHandling { get; private set; }

    /// <summary>Prints the usage message; null selects the default.</summary>
    public Action? Usage { get; set; }

    /// <summary>Where usage and errors go; standard error by default.</summary>
    public TextWriter Output => _output ?? Console.Error;

    /// <summary>Sets the destination of usage and error messages.</summary>
    public void SetOutput(TextWriter? output) => _output = output;

    /// <summary>Sets the name and error handling (Go <c>FlagSet.Init</c>).</summary>
    public void Init(string name, ErrorHandling errorHandling)
    {
        Name = name;
        ErrorHandling = errorHandling;
    }

    /// <summary>Reports whether Parse has run.</summary>
    public bool Parsed() => _parsed;

    /// <summary>The arguments left after the flags.</summary>
    public string[] Args() => _args;

    /// <summary>The number of arguments left after the flags.</summary>
    public long NArg() => _args.Length;

    /// <summary>Argument i after the flags, or "" if there is none.</summary>
    public string Arg(long i) => i < 0 || i >= _args.Length ? "" : _args[i];

    /// <summary>The number of flags that have been set.</summary>
    public long NFlag() => _actual.Count;

    /// <summary>Returns the named flag, or null.</summary>
    public Flag? Lookup(string name) => _formal.GetValueOrDefault(name);

    /// <summary>Visits every flag in name order.</summary>
    public void VisitAll(Action<Flag> fn)
    {
        foreach (Flag f in _formal.Values.OrderBy(f => f.Name, StringComparer.Ordinal))
        {
            fn(f);
        }
    }

    /// <summary>Visits the flags that have been set, in name order.</summary>
    public void Visit(Action<Flag> fn)
    {
        foreach (Flag f in _actual.Values.OrderBy(f => f.Name, StringComparer.Ordinal))
        {
            fn(f);
        }
    }

    /// <summary>Sets a flag by name and marks it set. Returns the error, or null.</summary>
    public Exception? Set(string name, string value)
    {
        if (!_formal.TryGetValue(name, out Flag? flag))
        {
            // A later definition of the name throws, as Go panics.
            _undef.Add(name);
            return new FlagException($"no such flag -{name}");
        }
        if (flag.Value.Set(value) is { } err)
        {
            return err;
        }
        _actual[name] = flag;
        return null;
    }

    /// <summary>Defines a flag with a custom value. Throws on a bad or repeated name, as Go panics.</summary>
    public void Var(Flag.IValue value, string name, string usage)
    {
        if (name.StartsWith('-'))
        {
            throw new InvalidOperationException(Sprintf($"flag {GoStrconv.Quote(name)} begins with -"));
        }
        if (name.Contains('=', StringComparison.Ordinal))
        {
            throw new InvalidOperationException(Sprintf($"flag {GoStrconv.Quote(name)} contains ="));
        }
        var flag = new Flag(name, usage, value, value.String());
        if (_formal.ContainsKey(name))
        {
            throw new InvalidOperationException(Sprintf(Name.Length == 0 ? $"flag redefined: {name}" : $"{Name} flag redefined: {name}"));
        }
        if (_undef.Contains(name))
        {
            throw new InvalidOperationException($"flag {name} set before being defined");
        }
        _formal[name] = flag;
    }

    public BoolValue Bool(string name, bool value, string usage)
    {
        var p = new BoolValue();
        BoolVar(p, name, value, usage);
        return p;
    }

    public void BoolVar(BoolValue p, string name, bool value, string usage)
    {
        p.Value = value;
        Var(p, name, usage);
    }

    public IntValue Int(string name, long value, string usage)
    {
        var p = new IntValue { Value = value };
        Var(p, name, usage);
        return p;
    }

    public Int64Value Int64(string name, long value, string usage)
    {
        var p = new Int64Value { Value = value };
        Var(p, name, usage);
        return p;
    }

    public UintValue Uint(string name, ulong value, string usage)
    {
        var p = new UintValue { Value = value };
        Var(p, name, usage);
        return p;
    }

    public Uint64Value Uint64(string name, ulong value, string usage)
    {
        var p = new Uint64Value { Value = value };
        Var(p, name, usage);
        return p;
    }

    public StringValue String(string name, string value, string usage)
    {
        var p = new StringValue();
        StringVar(p, name, value, usage);
        return p;
    }

    public void StringVar(StringValue p, string name, string value, string usage)
    {
        p.Value = value;
        Var(p, name, usage);
    }

    public Float64Value Float64(string name, double value, string usage)
    {
        var p = new Float64Value { Value = value };
        Var(p, name, usage);
        return p;
    }

    /// <summary>Defines a duration flag; value is in nanoseconds.</summary>
    public DurationValue Duration(string name, long value, string usage)
    {
        var p = new DurationValue { Value = value };
        Var(p, name, usage);
        return p;
    }

    /// <summary>
    /// Parses flags from arguments, which exclude the command name. Returns
    /// null, <see cref="Flag.ErrHelp"/>, or the error, as ErrorHandling says.
    /// </summary>
    public Exception? Parse(string[] arguments)
    {
        _parsed = true;
        _args = arguments;
        while (true)
        {
            bool seen = ParseOne(out Exception? err);
            if (seen)
            {
                continue;
            }
            if (err is null)
            {
                break;
            }
            switch (ErrorHandling)
            {
                case ErrorHandling.ContinueOnError:
                    return err;
                case ErrorHandling.ExitOnError:
                    Environment.Exit(err == Flag.ErrHelp ? 0 : 2);
                    break;
                case ErrorHandling.PanicOnError:
                    throw err;
            }
        }
        return null;
    }

    private bool ParseOne(out Exception? err)
    {
        err = null;
        if (_args.Length == 0)
        {
            return false;
        }
        string s = _args[0];
        if (s.Length < 2 || s[0] != '-')
        {
            return false;
        }
        int numMinuses = 1;
        if (s[1] == '-')
        {
            numMinuses++;
            if (s.Length == 2)
            {
                // "--" ends the flags.
                _args = _args[1..];
                return false;
            }
        }
        string name = s[numMinuses..];
        if (name.Length == 0 || name[0] == '-' || name[0] == '=')
        {
            err = Failf($"bad flag syntax: {s}");
            return false;
        }

        _args = _args[1..];
        bool hasValue = false;
        string value = "";
        int eq = name.IndexOf('=', 1);
        if (eq >= 1)
        {
            value = name[(eq + 1)..];
            hasValue = true;
            name = name[..eq];
        }

        if (!_formal.TryGetValue(name, out Flag? flag))
        {
            if (name is "help" or "h")
            {
                CallUsage();
                err = Flag.ErrHelp;
                return false;
            }
            err = Failf($"flag provided but not defined: -{name}");
            return false;
        }

        if (flag.Value is Flag.IBoolFlag fv && fv.IsBoolFlag())
        {
            if (hasValue)
            {
                if (fv.Set(value) is { } e)
                {
                    err = Failf($"invalid boolean value {GoStrconv.Quote(value)} for -{name}: {e.Message}");
                    return false;
                }
            }
            else if (fv.Set("true") is { } e)
            {
                err = Failf($"invalid boolean flag {name}: {e.Message}");
                return false;
            }
        }
        else
        {
            if (!hasValue && _args.Length > 0)
            {
                hasValue = true;
                value = _args[0];
                _args = _args[1..];
            }
            if (!hasValue)
            {
                err = Failf($"flag needs an argument: -{name}");
                return false;
            }
            if (flag.Value.Set(value) is { } e)
            {
                err = Failf($"invalid value {GoStrconv.Quote(value)} for flag -{name}: {e.Message}");
                return false;
            }
        }
        _actual[name] = flag;
        return true;
    }

    private string Sprintf(string msg)
    {
        Output.Write(msg + "\n");
        return msg;
    }

    private FlagException Failf(string msg)
    {
        Sprintf(msg);
        CallUsage();
        return new FlagException(msg);
    }

    private void CallUsage()
    {
        if (Usage is null)
        {
            DefaultUsage();
        }
        else
        {
            Usage();
        }
    }

    private void DefaultUsage()
    {
        Output.Write(Name.Length == 0 ? "Usage:\n" : $"Usage of {Name}:\n");
        PrintDefaults();
    }

    /// <summary>Prints every flag with its usage and non-zero default, as Go does.</summary>
    public void PrintDefaults()
    {
        VisitAll(flag =>
        {
            var b = new StringBuilder();
            b.Append("  -").Append(flag.Name);
            (string name, string usage) = Flag.UnquoteUsage(flag);
            if (name.Length > 0)
            {
                b.Append(' ').Append(name);
            }
            // A one-letter boolean flag keeps its usage on the same line.
            // Go measures in bytes.
            if (Encoding.UTF8.GetByteCount(b.ToString()) <= 4)
            {
                b.Append('\t');
            }
            else
            {
                b.Append("\n    \t");
            }
            b.Append(usage.Replace("\n", "\n    \t", StringComparison.Ordinal));
            if (flag.DefValue != ZeroString(flag.Value))
            {
                b.Append(flag.Value is StringValue ? $" (default {GoStrconv.Quote(flag.DefValue)})" : $" (default {flag.DefValue})");
            }
            Output.Write(b.Append('\n').ToString());
        });
    }

    private static string ZeroString(Flag.IValue v) => v is Flag.IZeroString z ? z.ZeroString() : "";
}

/// <summary>A bool flag value.</summary>
public sealed class BoolValue : Flag.IGetter, Flag.IBoolFlag, Flag.IZeroString
{
    public bool Value;

    public string String() => Value ? "true" : "false";

    public Exception? Set(string s)
    {
        switch (s)
        {
            case "1" or "t" or "T" or "TRUE" or "true" or "True":
                Value = true;
                return null;
            case "0" or "f" or "F" or "FALSE" or "false" or "False":
                Value = false;
                return null;
            default:
                // Go stores the parse result, false, even on an error.
                Value = false;
                return FlagValues.ErrParse;
        }
    }

    public object? Get() => Value;

    public bool IsBoolFlag() => true;

    public string ZeroString() => "false";
}

/// <summary>An int flag value (Go int is 64 bits).</summary>
public sealed class IntValue : Flag.IGetter, Flag.IZeroString
{
    public long Value;

    public string String() => Value.ToString(CultureInfo.InvariantCulture);

    public Exception? Set(string s) => FlagValues.Int(s, ref Value);

    public object? Get() => Value;

    public string ZeroString() => "0";
}

/// <summary>An int64 flag value.</summary>
public sealed class Int64Value : Flag.IGetter, Flag.IZeroString
{
    public long Value;

    public string String() => Value.ToString(CultureInfo.InvariantCulture);

    public Exception? Set(string s) => FlagValues.Int(s, ref Value);

    public object? Get() => Value;

    public string ZeroString() => "0";
}

/// <summary>A uint flag value (Go uint is 64 bits).</summary>
public sealed class UintValue : Flag.IGetter, Flag.IZeroString
{
    public ulong Value;

    public string String() => Value.ToString(CultureInfo.InvariantCulture);

    public Exception? Set(string s) => FlagValues.Uint(s, ref Value);

    public object? Get() => Value;

    public string ZeroString() => "0";
}

/// <summary>A uint64 flag value.</summary>
public sealed class Uint64Value : Flag.IGetter, Flag.IZeroString
{
    public ulong Value;

    public string String() => Value.ToString(CultureInfo.InvariantCulture);

    public Exception? Set(string s) => FlagValues.Uint(s, ref Value);

    public object? Get() => Value;

    public string ZeroString() => "0";
}

/// <summary>A string flag value.</summary>
public sealed class StringValue : Flag.IGetter, Flag.IZeroString
{
    public string Value = "";

    public string String() => Value;

    public Exception? Set(string s)
    {
        Value = s;
        return null;
    }

    public object? Get() => Value;

    public string ZeroString() => "";
}

/// <summary>A float64 flag value.</summary>
public sealed class Float64Value : Flag.IGetter, Flag.IZeroString
{
    public double Value;

    public string String() => FlagValues.FormatFloat(Value);

    public Exception? Set(string s)
    {
        // Go stores the parse result even on an error: 0, or +-Inf on overflow.
        bool ok = FlagValues.TryParseFloat(s, out double v, out bool range);
        Value = v;
        return ok ? null : range ? FlagValues.ErrRange : FlagValues.ErrParse;
    }

    public object? Get() => Value;

    public string ZeroString() => "0";
}

/// <summary>A duration flag value in nanoseconds.</summary>
public sealed class DurationValue : Flag.IGetter, Flag.IZeroString
{
    public long Value;

    public string String() => new Time.Duration(Value).ToString();

    public Exception? Set(string s)
    {
        // Go stores the parse result, 0, even on an error.
        bool ok = GoTime.TryParseDuration(s, out long d, out _);
        Value = ok ? d : 0;
        return ok ? null : FlagValues.ErrParse;
    }

    public object? Get() => Value;

    public string ZeroString() => "0s";
}

internal static class FlagValues
{
    public static readonly FlagException ErrParse = new("parse error");
    public static readonly FlagException ErrRange = new("value out of range");

    public static Exception? Int(string s, ref long value)
    {
        try
        {
            value = GoStrconv.ParseInt(s, 0);
            return null;
        }
        catch (GoNumError e)
        {
            // Go stores ParseInt's result even on an error: 0, or the clamped value.
            value = !e.IsRange ? 0 : s.StartsWith('-') ? long.MinValue : long.MaxValue;
            return e.IsRange ? ErrRange : ErrParse;
        }
    }

    public static Exception? Uint(string s, ref ulong value)
    {
        try
        {
            value = GoStrconv.ParseUint(s, 0);
            return null;
        }
        catch (GoNumError e)
        {
            value = e.IsRange ? ulong.MaxValue : 0;
            return e.IsRange ? ErrRange : ErrParse;
        }
    }

    /// <summary>
    /// Approximates strconv.ParseFloat(s, 64) for decimal text, "inf",
    /// "infinity", and "nan". Hex floats and underscores are rejected.
    /// </summary>
    public static bool TryParseFloat(string s, out double v, out bool range)
    {
        range = false;
        v = 0;
        string t = s.StartsWith('+') || s.StartsWith('-') ? s[1..] : s;
        bool neg = s.StartsWith('-');
        switch (t.ToLowerInvariant())
        {
            case "inf" or "infinity":
                v = neg ? double.NegativeInfinity : double.PositiveInfinity;
                return true;
            case "nan" when t.Length == s.Length:
                v = double.NaN;
                return true;
        }
        if (t.Length == 0 || !t.All(c => c is (>= '0' and <= '9') or '.' or 'e' or 'E' or '+' or '-'))
        {
            return false;
        }
        if (!double.TryParse(s, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent,
            CultureInfo.InvariantCulture, out v))
        {
            v = 0;
            return false;
        }
        if (double.IsInfinity(v))
        {
            range = true;
            return false;
        }
        return true;
    }

    /// <summary>
    /// strconv.FormatFloat(v, 'g', -1, 64): the shortest digits, in exponent
    /// form when the exponent is below -4 or at least 6.
    /// </summary>
    public static string FormatFloat(double v)
    {
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (double.IsInfinity(v))
        {
            return v > 0 ? "+Inf" : "-Inf";
        }
        if (v == 0)
        {
            return BitConverter.DoubleToInt64Bits(v) < 0 ? "-0" : "0";
        }
        // "R" gives the shortest digits that round trip, as Go's shortest mode.
        string shortest = Math.Abs(v).ToString("R", CultureInfo.InvariantCulture);
        string digits = ShortestDigits(shortest, out int exp);
        string sign = v < 0 ? "-" : "";
        if (exp < -4 || exp >= 6)
        {
            string mant = digits.Length > 1 ? digits[0] + "." + digits[1..] : digits;
            string es = exp < 0 ? "-" : "+";
            int ae = Math.Abs(exp);
            return $"{sign}{mant}e{es}{(ae < 10 ? "0" : "")}{ae}";
        }
        // %f with the shortest digits.
        int dp = exp + 1;
        string body = dp <= 0 ? "0." + new string('0', -dp) + digits
            : dp >= digits.Length ? digits + new string('0', dp - digits.Length)
            : digits[..dp] + "." + digits[dp..];
        return sign + body;
    }

    /// <summary>Splits a round-trip number into significant digits and the decimal exponent of the first.</summary>
    private static string ShortestDigits(string r, out int exp)
    {
        int e = r.IndexOfAny(['E', 'e']);
        string m = e >= 0 ? r[..e] : r;
        int e10 = e >= 0 ? int.Parse(r[(e + 1)..], CultureInfo.InvariantCulture) : 0;
        int dot = m.IndexOf('.');
        string intPart = dot >= 0 ? m[..dot] : m;
        string all = m.Replace(".", "", StringComparison.Ordinal);
        int lead = all.Length - all.TrimStart('0').Length;
        // The first significant digit sits at position lead of all; the
        // decimal point follows intPart.
        exp = intPart.Length - 1 - lead + e10;
        string d = all.TrimStart('0').TrimEnd('0');
        return d.Length > 0 ? d : "0";
    }

}
