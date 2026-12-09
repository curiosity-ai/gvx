// Port of pkg/oci/terminal.go, terminal_unix.go, terminal_linux.go,
// terminal_darwin.go, terminal_windows.go, and terminal_other.go. The host
// terminal checks use the .NET console, which knows whether the standard
// streams are terminals; echo is turned off by reading keys without echo.

using System.Text;

namespace Gvx.Oci;

/// <summary>Terminal helpers of the login and save commands.</summary>
public static class Terminal
{
    /// <summary>The file descriptor of a standard stream, or -1.</summary>
    public enum StdStream
    {
        None = -1,
        Stdin = 0,
        Stdout = 1,
        Stderr = 2,
    }

    /// <summary>IsTerminal: whether the standard stream is a terminal.</summary>
    public static bool IsTerminal(StdStream s) => s switch
    {
        StdStream.Stdin => !Console.IsInputRedirected,
        StdStream.Stdout => !Console.IsOutputRedirected,
        StdStream.Stderr => !Console.IsErrorRedirected,
        _ => false,
    };

    /// <summary>ReadLine reads one line byte by byte, without a trailing carriage return.</summary>
    public static string ReadLine(Stream r)
    {
        var line = new List<byte>();
        Span<byte> b = stackalloc byte[1];
        while (true)
        {
            int n = r.Read(b);
            if (n == 0)
            {
                break;
            }
            if (b[0] == '\n')
            {
                break;
            }
            line.Add(b[0]);
        }
        return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
    }

    /// <summary>
    /// ReadPassword reads a password without echo from a terminal standard
    /// input, after writing a prompt. Other input reads one line.
    /// </summary>
    public static string ReadPassword(Stream input, StdStream inputKind, TextWriter prompt)
    {
        if (!IsTerminal(inputKind))
        {
            return ReadLine(input);
        }
        try
        {
            prompt.Write("Password: ");
            prompt.Flush();
        }
        catch (IOException e)
        {
            throw new OciException("oci: write the password prompt: " + e.Message, e);
        }
        var sb = new StringBuilder();
        try
        {
            while (true)
            {
                ConsoleKeyInfo k = Console.ReadKey(intercept: true);
                if (k.Key == ConsoleKey.Enter)
                {
                    break;
                }
                if (k.Key == ConsoleKey.Backspace)
                {
                    if (sb.Length > 0)
                    {
                        sb.Length--;
                    }
                    continue;
                }
                sb.Append(k.KeyChar);
            }
        }
        catch (InvalidOperationException e)
        {
            prompt.Write("\n");
            throw new OciException("oci: read the password: " + e.Message, e);
        }
        prompt.Write("\n");
        return sb.ToString();
    }
}
