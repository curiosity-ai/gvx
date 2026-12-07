using System.Globalization;
using System.Text;
using Gvx.Tcpip;

namespace Gvx.Tests;

/// <summary>
/// Replays the "op inputs => outputs" files of tests/golden/tcpip. Each op
/// handler rebuilds the output text with the port; the replay fails with the
/// first mismatching lines.
/// </summary>
internal static class TcpipGolden
{
    public delegate string Handler(string[] f);

    public static void Replay(string file, int minLines, Dictionary<string, Handler> handlers) =>
        Replay("tcpip", file, minLines, handlers);

    /// <summary>Replays a file of another golden directory, such as tcpipext.</summary>
    public static void Replay(string dir, string file, int minLines, Dictionary<string, Handler> handlers)
    {
        var failures = new List<string>();
        int count = 0;
        foreach (string line in Golden.Lines(dir, file))
        {
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            Assert.True(sep > 0, line);
            string[] f = line[..sep].Split(' ');
            string want = line[(sep + 4)..];
            Assert.True(handlers.TryGetValue(f[0], out Handler? h), $"no handler for {f[0]}");
            string got;
            try
            {
                got = h!(f);
            }
            catch (Exception e)
            {
                got = $"<{e.GetType().Name}: {e.Message}>";
            }
            if (got != want && failures.Count < 10)
            {
                failures.Add($"{line[..sep]}\n  want: {want}\n  got:  {got}");
            }
            if (got != want && failures.Count >= 10)
            {
                failures.Add("...");
            }
            count++;
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures.Distinct()));
        Assert.True(count >= minLines, $"{file}: only {count} lines");
    }

    public static byte[] Unhex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    public static string Hx(ReadOnlySpan<byte> b) => b.Length == 0 ? "-" : Convert.ToHexStringLower(b);

    public static string B(bool b) => b ? "true" : "false";

    public static string Q(string s) => "\"" + s + "\"";

    public static Address Addr(string hex)
    {
        byte[] b = Unhex(hex);
        return b.Length == 0 ? default : Address.AddrFromSlice(b);
    }

    public static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    public static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    public static bool Bool(string s) => s switch
    {
        "true" => true,
        "false" => false,
        _ => throw new FormatException(s),
    };

    /// <summary>Go %v of an error: its message, or "&lt;nil&gt;".</summary>
    public static string Err(Gvx.Errors.GoError? e) => e is null ? "<nil>" : e.Message;

    public static string Join(string sep, IEnumerable<string> items) => string.Join(sep, items);

    public static string Ascii(byte[] b) => Encoding.Latin1.GetString(b);
}
