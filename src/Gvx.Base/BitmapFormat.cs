// Port of pkg/bitmap/format.go.

namespace Gvx;

/// <summary>List formatting and parsing of bitmaps (Go: bitmap.FormatList, ParseList).</summary>
public static class BitmapFormat
{
    /// <summary>
    /// Lists the indices of set bits of b, separated by commas, with runs
    /// abbreviated: "0,2,4", "0,3-7,10", "0-10" (Go: FormatList).
    /// </summary>
    public static string FormatList(in Bitmap b)
    {
        uint[] ones = b.ToSlice();
        if (ones.Length == 0)
        {
            return "";
        }
        var elems = new List<string>(ones.Length);
        uint runStart = ones[0];
        uint lastVal = ones[0];
        bool inRun = false;
        for (int i = 1; i < ones.Length; i++)
        {
            uint v = ones[i];
            uint last = lastVal;
            lastVal = v;
            if (last + 1 == v)
            {
                // In a contiguous block of ones.
                if (!inRun)
                {
                    runStart = last;
                    inRun = true;
                }
                continue;
            }
            // Non-contiguous bit.
            if (inRun)
            {
                elems.Add($"{runStart}-{last}");
                inRun = false;
                continue;
            }
            // Lone non-contiguous bit.
            elems.Add(last.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        // Process a potential final run.
        if (inRun)
        {
            elems.Add($"{runStart}-{lastVal}");
        }
        else
        {
            elems.Add(lastVal.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return string.Join(",", elems);
    }

    private static string? ParseToken(string token, out uint start, out uint end)
    {
        start = end = 0;
        int dash = token.IndexOf('-', StringComparison.Ordinal);
        if (dash < 0)
        {
            if (!GoText.TryParseUint(token, 10, 32, out ulong val, out string? err))
            {
                return err;
            }
            start = end = (uint)val;
            return null;
        }
        if (!GoText.TryParseUint(token[..dash], 10, 32, out ulong val1, out string? err1))
        {
            return err1;
        }
        if (!GoText.TryParseUint(token[(dash + 1)..], 10, 32, out ulong val2, out string? err2))
        {
            return err2;
        }
        if (val1 > val2)
        {
            return $"start ({val1}) must not exceed end ({val2})";
        }
        start = (uint)val1;
        end = (uint)val2;
        return null;
    }

    /// <summary>
    /// Parses a comma separated list of indices and ranges into a bitmap of
    /// bitLimit bits; input after the first newline or NUL is ignored. Returns
    /// null on success or Go's error text (Go: ParseList).
    /// </summary>
    public static string? ParseList(string input, uint bitLimit, out Bitmap b)
    {
        b = new Bitmap(bitLimit);
        int termIdx = input.IndexOfAny(['\n', '\0']);
        if (termIdx != -1)
        {
            input = input[..termIdx];
        }
        input = GoText.TrimSpace(input);
        if (input.Length == 0)
        {
            return null;
        }
        foreach (string t in input.Split(','))
        {
            string? err = ParseToken(GoText.TrimSpace(t), out uint start, out uint end);
            if (err is not null)
            {
                return err;
            }
            if (end >= bitLimit)
            {
                return $"bit {end} is outside bitmap limit {bitLimit}";
            }
            for (uint i = start; i <= end; i++)
            {
                b.Add(i);
                if (i == uint.MaxValue)
                {
                    break;
                }
            }
        }
        return null;
    }
}
