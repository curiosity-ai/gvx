// Port of the parts of Go's strings package that work on UTF-16 strings.

namespace Gvx;

public static partial class GoText
{
    /// <summary>strings.TrimSpace. Every Unicode space lies in the BMP, so chars suffice.</summary>
    public static string TrimSpace(string s)
    {
        int start = 0, end = s.Length;
        while (start < end && IsSpace(s[start]))
        {
            start++;
        }
        while (end > start && IsSpace(s[end - 1]))
        {
            end--;
        }
        return s[start..end];
    }

    /// <summary>unicode.IsControl: the C0 and C1 control characters.</summary>
    public static bool IsControl(int r) => r < 0x20 || (r >= 0x7F && r < 0xA0);
}
