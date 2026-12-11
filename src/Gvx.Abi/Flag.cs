// Port of pkg/abi/flag.go.

using System.Collections;
using System.Globalization;
using System.Text;

namespace Gvx.Abi;

/// <summary>An ordered list of bit flags and their names (Go: abi.FlagSet).</summary>
public sealed class FlagSet : IEnumerable<(ulong Flag, string Name)>
{
    private readonly List<(ulong Flag, string Name)> _flags = [];

    /// <summary>Adds a flag. Supports collection initializers.</summary>
    public void Add(ulong flag, string name) => _flags.Add((flag, name));

    /// <summary>Formats val with flag names. Unknown bits remain as hex.</summary>
    public string Parse(ulong val)
    {
        var sb = new StringBuilder();
        foreach (var (flag, name) in _flags)
        {
            if ((val & flag) == flag)
            {
                if (sb.Length != 0) sb.Append('|');
                sb.Append(name);
                val &= ~flag;
            }
        }
        if (val != 0)
        {
            if (sb.Length != 0) sb.Append('|');
            sb.Append("0x").Append(val.ToString("x", CultureInfo.InvariantCulture));
        }
        return sb.Length == 0 ? "0x0" : sb.ToString();
    }

    /// <inheritdoc/>
    public IEnumerator<(ulong Flag, string Name)> GetEnumerator() => _flags.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>Maps syscall values to names (Go: abi.ValueSet).</summary>
public sealed class ValueSet : IEnumerable<KeyValuePair<ulong, string>>
{
    private readonly Dictionary<ulong, string> _values = [];

    /// <summary>Adds a value. Supports collection initializers.</summary>
    public void Add(ulong value, string name) => _values.Add(value, name);

    /// <summary>Returns the name of a value, if any.</summary>
    public bool TryGetName(ulong value, out string name) => _values.TryGetValue(value, out name!);

    /// <summary>Returns the name of val, or val in hex with a 0x prefix.</summary>
    public string Parse(ulong val) =>
        _values.TryGetValue(val, out var v) ? v : "0x" + val.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Returns the name of val, or val in decimal.</summary>
    public string ParseDecimal(ulong val) =>
        _values.TryGetValue(val, out var v) ? v : val.ToString(CultureInfo.InvariantCulture);

    /// <summary>Returns the value named name, or false and ulong.MaxValue.</summary>
    public bool ParseName(string name, out ulong value)
    {
        foreach (var (k, v) in _values)
        {
            if (v == name)
            {
                value = k;
                return true;
            }
        }
        value = ulong.MaxValue;
        return false;
    }

    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<ulong, string>> GetEnumerator() => _values.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
