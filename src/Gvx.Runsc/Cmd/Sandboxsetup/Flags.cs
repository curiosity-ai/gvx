// Port of runsc/cmd/sandboxsetup/flags.go and fdmappings.go: flag values that
// may appear several times.

using System.Globalization;
using Gvx.Runsc.Boot.Sentryapi;

namespace Gvx.Runsc.Cmd.Sandboxsetup;

/// <summary>A list of integers from a repeated, comma-separated flag (Go: IntFlags).</summary>
public sealed class IntFlags : List<long>, Flag.IGetter
{
    /// <summary>The values joined by commas.</summary>
    public string String() => string.Join(',', this.Select(v => v.ToString(CultureInfo.InvariantCulture)));

    /// <summary>The flag value itself.</summary>
    public object? Get() => this;

    /// <summary>The values.</summary>
    public List<long> GetArray() => this;

    /// <summary>Wraps each value in an owned descriptor (Go: GetFDs).</summary>
    public List<Gvx.Fd.FD> GetFDs() => [.. this.Select(Gvx.Fd.FD.New)];

    /// <summary>Appends the comma-separated values of s. Returns the error, or null.</summary>
    public Exception? Set(string s)
    {
        foreach (string sFD in s.Split(','))
        {
            if (!GoText.TryAtoi(sFD, out long fd, out string? err))
            {
                return new RunscException($"invalid flag value: {err}");
            }
            if (fd < -1)
            {
                return new RunscException($"flag value must be >= -1: {fd.ToString(CultureInfo.InvariantCulture)}");
            }
            Add(fd);
        }
        return null;
    }
}

/// <summary>Guest to host descriptor mappings from a repeated flag (Go: FDMappings).</summary>
public sealed class FDMappings : List<FDMapping>, Flag.IGetter
{
    /// <summary>The mappings as host:guest pairs joined by commas.</summary>
    public string String() => string.Join(',', this.Select(m => $"{m.Host.ToString(CultureInfo.InvariantCulture)}:{m.Guest.ToString(CultureInfo.InvariantCulture)}"));

    /// <summary>The flag value itself.</summary>
    public object? Get() => this;

    /// <summary>The mappings.</summary>
    public List<FDMapping> GetArray() => this;

    /// <summary>
    /// Appends the mappings of s: "M:N" pairs, or a single integer that maps
    /// a descriptor to itself (which ends parsing, as in Go).
    /// </summary>
    public Exception? Set(string s)
    {
        foreach (string m in s.Split(','))
        {
            string[] split = m.Split(':');
            if (split.Length != 2)
            {
                if (!GoText.TryAtoi(split[0], out long fd, out _))
                {
                    return new RunscException("invalid flag value: must be an integer or a mapping of format M:N");
                }
                Add(new FDMapping { Guest = fd, Host = fd });
                return null;
            }
            if (!GoText.TryAtoi(split[0], out long fdHost, out string? err))
            {
                return new RunscException($"invalid flag host value: {err}");
            }
            if (fdHost < 0)
            {
                return new RunscException($"flag host value must be >= 0: {fdHost.ToString(CultureInfo.InvariantCulture)}");
            }
            if (!GoText.TryAtoi(split[1], out long fdGuest, out err))
            {
                return new RunscException($"invalid flag guest value: {err}");
            }
            if (fdGuest < 0)
            {
                return new RunscException($"flag guest value must be >= 0: {fdGuest.ToString(CultureInfo.InvariantCulture)}");
            }
            Add(new FDMapping { Guest = fdGuest, Host = fdHost });
        }
        return null;
    }
}
