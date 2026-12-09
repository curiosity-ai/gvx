// Port of pkg/rungvx/flagparse.go and envfile.go: flag normalization (flags
// after positional arguments, clustered short flags) and env file parsing.

using System.Text;
using Gvx.Runsc;
using FlagT = Gvx.Runsc.Flag;

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    internal static bool IsBoolFlag(FlagT? f) => f?.Value is FlagT.IBoolFlag bf && bf.IsBoolFlag();

    internal static bool FlagVisited(FlagSet fs, string name)
    {
        bool visited = false;
        fs.Visit(f =>
        {
            if (f.Name == name)
            {
                visited = true;
            }
        });
        return visited;
    }

    internal static string[] NormalizeRunArgs(FlagSet fs, string[] args) => NormalizeArgs(fs, args, true);

    internal static string[] NormalizeCommandArgs(FlagSet fs, string[] args) => NormalizeArgs(fs, args, false);

    internal static string[] NormalizeArgs(FlagSet fs, string[] args, bool stopAtPositional)
    {
        var flagArgs = new List<string>(args.Length);
        var posArgs = new List<string>();
        bool missingValue = false;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg == "--")
            {
                if (missingValue)
                {
                    return [.. flagArgs];
                }
                if (stopAtPositional)
                {
                    flagArgs.AddRange(args[i..]);
                    return [.. flagArgs];
                }
                posArgs.AddRange(args[(i + 1)..]);
                break;
            }
            if (arg == "-" || !arg.StartsWith('-'))
            {
                if (stopAtPositional)
                {
                    flagArgs.AddRange(args[i..]);
                    return [.. flagArgs];
                }
                posArgs.Add(arg);
                continue;
            }
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                (string name, bool hasEq) = CutName(arg[2..]);
                flagArgs.Add(arg);
                if (!hasEq && fs.Lookup(name) is { } f && !IsBoolFlag(f))
                {
                    if (i + 1 < args.Length && args[i + 1] != "--")
                    {
                        i++;
                        flagArgs.Add(args[i]);
                    }
                    else
                    {
                        missingValue = true;
                    }
                }
                continue;
            }
            string body = arg[1..];
            (string sname, bool shasEq) = CutName(body);
            if (fs.Lookup(sname) is { } sf)
            {
                flagArgs.Add(arg);
                if (!shasEq && !IsBoolFlag(sf))
                {
                    if (i + 1 < args.Length && args[i + 1] != "--")
                    {
                        i++;
                        flagArgs.Add(args[i]);
                    }
                    else
                    {
                        missingValue = true;
                    }
                }
                continue;
            }
            if (sname is "h" or "help" && !shasEq)
            {
                flagArgs.Add(arg);
                continue;
            }
            if (Encoding.UTF8.GetByteCount(body) > 1)
            {
                if (ExpandShortToken(fs, body, out List<string> expanded, out bool needNext))
                {
                    flagArgs.AddRange(expanded);
                    if (needNext)
                    {
                        if (i + 1 < args.Length && args[i + 1] != "--")
                        {
                            i++;
                            flagArgs.Add(args[i]);
                        }
                        else
                        {
                            missingValue = true;
                        }
                    }
                    continue;
                }
            }
            flagArgs.Add(arg);
        }
        if (stopAtPositional || posArgs.Count == 0 || missingValue)
        {
            return [.. flagArgs];
        }
        return [.. flagArgs, "--", .. posArgs];
    }

    private static (string Name, bool HasEq) CutName(string s)
    {
        int eq = s.IndexOf('=');
        return eq < 0 ? (s, false) : (s[..eq], true);
    }

    // Go walks the body byte by byte; a non-ASCII byte never names a flag, so
    // walking chars gives the same results.
    internal static bool ExpandShortToken(FlagSet fs, string body, out List<string> expanded, out bool needNext)
    {
        expanded = [];
        needNext = false;
        for (int j = 0; j < body.Length; j++)
        {
            string ch = body.Substring(j, 1);
            if (body[j] >= 0x80)
            {
                expanded = [];
                return false;
            }
            FlagT? f = fs.Lookup(ch);
            if (f is null)
            {
                expanded = [];
                return false;
            }
            if (IsBoolFlag(f))
            {
                if (j + 1 < body.Length && body[j + 1] == '=')
                {
                    expanded.Add("-" + ch + body[(j + 1)..]);
                    return true;
                }
                expanded.Add("-" + ch);
                continue;
            }
            if (j + 1 < body.Length)
            {
                if (body[j + 1] == '=')
                {
                    expanded.Add("-" + ch + body[(j + 1)..]);
                }
                else
                {
                    expanded.Add("-" + ch);
                    expanded.Add(body[(j + 1)..]);
                }
                return true;
            }
            expanded.Add("-" + ch);
            needNext = true;
            return true;
        }
        return expanded.Count > 0;
    }

    // ------------------------------------------------------------- envfile.go

    /// <summary>resolveEnvEntry: KEY=VALUE, or KEY copied from the host. Throws with Go's text.</summary>
    internal static bool ResolveEnvEntry(string entry, Func<string, string?> lookup, out string kv)
    {
        kv = "";
        (string key, bool hasValue) = CutName(entry);
        if (key.Length == 0)
        {
            throw new RungvxException($"invalid environment variable {GoText.Quote(entry)}: the name is empty");
        }
        if (key.Contains(' ') || key.Contains('\t'))
        {
            throw new RungvxException($"invalid environment variable {GoText.Quote(entry)}: the name contains white space");
        }
        if (hasValue)
        {
            kv = entry;
            return true;
        }
        if (lookup(key) is { } value)
        {
            kv = key + "=" + value;
            return true;
        }
        return false;
    }

    /// <summary>parseEnvFile over the bytes of a file. Throws with Go's text.</summary>
    internal static List<string> ParseEnvFile(ReadOnlySpan<byte> data, Func<string, string?> lookup)
    {
        var outv = new List<string>();
        int n = 1;
        int start = 0;
        while (start < data.Length)
        {
            int nl = data[start..].IndexOf((byte)'\n');
            ReadOnlySpan<byte> raw = nl < 0 ? data[start..] : data.Slice(start, nl);
            start = nl < 0 ? data.Length : start + nl + 1;
            if (raw.Length > 1 << 20)
            {
                throw new RungvxException("read the env file: bufio.Scanner: token too long");
            }
            string line = Encoding.UTF8.GetString(raw);
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }
            line = line.TrimStart(' ', '\t');
            if (line.Length != 0 && !line.StartsWith('#'))
            {
                try
                {
                    if (ResolveEnvEntry(line, lookup, out string kv))
                    {
                        outv.Add(kv);
                    }
                }
                catch (RungvxException e)
                {
                    throw new RungvxException($"line {n}: {e.Message}", e);
                }
            }
            n++;
        }
        return outv;
    }

    /// <summary>os.LookupEnv.</summary>
    internal static string? LookupEnv(string key) => Environment.GetEnvironmentVariable(key);

    /// <summary>readEnvFile.</summary>
    internal static List<string> ReadEnvFile(string path)
    {
        byte[] data = ReadHostFile(path);
        return ParseEnvFile(data, LookupEnv);
    }
}

/// <summary>An error of the rungvx CLI with Go's text.</summary>
public class RungvxException(string message, Exception? inner = null) : Exception(message, inner);
