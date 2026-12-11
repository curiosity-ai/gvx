// Port of runsc/specutils/gofer_conf.go.

using System.Text.Json.Serialization;

namespace Gvx.Runsc.Specutils;

/// <summary>The upper layer of a gofer mount (Go: GoferMountConfUpperType).</summary>
public enum GoferMountConfUpperType : byte
{
    /// <summary>No overlay: the mount is not overlaid.</summary>
    NoOverlay,

    /// <summary>An overlay backed by application memory.</summary>
    MemoryOverlay,

    /// <summary>An overlay backed by a host file in the mount itself.</summary>
    SelfOverlay,

    /// <summary>An overlay backed by a host file in an anonymous directory.</summary>
    AnonOverlay,

    /// <summary>One past the last valid value.</summary>
    UpperMax,
}

/// <summary>The lower layer of a gofer mount (Go: GoferMountConfLowerType).</summary>
public enum GoferMountConfLowerType : byte
{
    /// <summary>No lower layer; the mount is backed by tmpfs.</summary>
    NoneLower,

    /// <summary>A lisafs lower layer.</summary>
    Lisafs,

    /// <summary>An EROFS lower layer.</summary>
    Erofs,

    /// <summary>One past the last valid value.</summary>
    LowerMax,
}

/// <summary>String and Set of the layer types.</summary>
public static class GoferMountConfTypes
{
    /// <summary>The flag form. Throws for invalid values, as Go panics.</summary>
    public static string String(this GoferMountConfUpperType u) => u switch
    {
        GoferMountConfUpperType.NoOverlay => "none",
        GoferMountConfUpperType.MemoryOverlay => "memory",
        GoferMountConfUpperType.SelfOverlay => "self",
        GoferMountConfUpperType.AnonOverlay => "anon",
        _ => throw new InvalidOperationException($"Invalid gofer mount config upper layer type: {(byte)u}"),
    };

    /// <summary>Parses the flag form. Returns Go's error text, or null.</summary>
    public static string? SetUpper(string v, out GoferMountConfUpperType u)
    {
        switch (v)
        {
            case "none": u = GoferMountConfUpperType.NoOverlay; return null;
            case "memory": u = GoferMountConfUpperType.MemoryOverlay; return null;
            case "self": u = GoferMountConfUpperType.SelfOverlay; return null;
            case "anon": u = GoferMountConfUpperType.AnonOverlay; return null;
        }
        u = default;
        return $"invalid gofer mount config upper layer type: {v}";
    }

    /// <summary>The flag form. Throws for invalid values, as Go panics.</summary>
    public static string String(this GoferMountConfLowerType l) => l switch
    {
        GoferMountConfLowerType.NoneLower => "none",
        GoferMountConfLowerType.Lisafs => "lisafs",
        GoferMountConfLowerType.Erofs => "erofs",
        _ => throw new InvalidOperationException($"Invalid gofer mount config lower layer type: {(byte)l}"),
    };

    /// <summary>Parses the flag form. Returns Go's error text, or null.</summary>
    public static string? SetLower(string v, out GoferMountConfLowerType l)
    {
        switch (v)
        {
            case "none": l = GoferMountConfLowerType.NoneLower; return null;
            case "lisafs": l = GoferMountConfLowerType.Lisafs; return null;
            case "erofs": l = GoferMountConfLowerType.Erofs; return null;
        }
        l = default;
        return $"invalid gofer mount config lower layer type: {v}";
    }
}

/// <summary>The configuration of a gofer mount (Go: GoferMountConf).</summary>
public sealed class GoferMountConf
{
    [JsonPropertyName("lower")]
    public GoferMountConfLowerType Lower { get; set; }

    [JsonPropertyName("upper")]
    public GoferMountConfUpperType Upper { get; set; }

    /// <summary>The overlay size limit, such as "10M". Empty means no limit.</summary>
    [JsonIgnore]
    public string Size { get; set; } = "";

    // Size as JSON: omitted when empty (Go: omitempty).
    [JsonPropertyName("size")]
    [JsonInclude]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private string? SizeJson
    {
        get => Size.Length == 0 ? null : Size;
        set => Size = value ?? "";
    }

    /// <summary>True when the gofer serves the mount and its target is not a directory.</summary>
    [JsonPropertyName("nonDir")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool NonDir { get; set; }

    /// <summary>True when the mount must not use directfs.</summary>
    [JsonPropertyName("suppressDirectFS")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool SuppressDirectFS { get; set; }

    /// <summary>A copy of the configuration.</summary>
    public GoferMountConf Clone() => (GoferMountConf)MemberwiseClone();

    /// <summary>The flag form, such as "lisafs:self:nodirectfs:size=10M".</summary>
    public override string ToString()
    {
        string res = $"{Lower.String()}:{Upper.String()}";
        if (SuppressDirectFS)
        {
            res += ":nodirectfs";
        }
        if (Size.Length != 0)
        {
            res += ":size=" + Size;
        }
        return res;
    }

    /// <summary>Parses the flag form into this value. Returns Go's error text, or null; on error nothing changes.</summary>
    public string? Set(string v)
    {
        string[] parts = v.Split(':');
        if (parts.Length < 2)
        {
            return $"invalid gofer mount config format: {GoText.Quote(v)}";
        }
        var parsed = new GoferMountConf();
        if (GoferMountConfTypes.SetLower(parts[0], out GoferMountConfLowerType lower) is { } e1)
        {
            return e1;
        }
        parsed.Lower = lower;
        if (GoferMountConfTypes.SetUpper(parts[1], out GoferMountConfUpperType upper) is { } e2)
        {
            return e2;
        }
        parsed.Upper = upper;
        ReadOnlySpan<string> rest = parts.AsSpan(2);
        if (rest.Length > 0 && rest[0] == "nodirectfs")
        {
            parsed.SuppressDirectFS = true;
            rest = rest[1..];
        }
        if (rest.Length > 0)
        {
            if (!rest[0].StartsWith("size=", StringComparison.Ordinal) || rest.Length > 1)
            {
                return $"invalid gofer mount config format: {GoText.Quote(v)}";
            }
            parsed.Size = rest[0]["size=".Length..];
        }
        if (!parsed.Valid())
        {
            return $"invalid gofer mount config: {GoText.Quote(v)}";
        }
        Lower = parsed.Lower;
        Upper = parsed.Upper;
        Size = parsed.Size;
        NonDir = parsed.NonDir;
        SuppressDirectFS = parsed.SuppressDirectFS;
        return null;
    }

    /// <summary>Whether a filestore file backs the upper layer.</summary>
    public bool IsFilestorePresent() => Upper is GoferMountConfUpperType.SelfOverlay or GoferMountConfUpperType.AnonOverlay;

    /// <summary>Whether the filestore lives in the mount itself.</summary>
    public bool IsSelfBacked() => Upper == GoferMountConfUpperType.SelfOverlay;

    /// <summary>Whether the mount needs an overlay.</summary>
    public bool ShouldUseOverlayfs() => Lower != GoferMountConfLowerType.NoneLower && Upper != GoferMountConfUpperType.NoOverlay;

    /// <summary>Whether the mount is backed by tmpfs.</summary>
    public bool ShouldUseTmpfs() => Lower == GoferMountConfLowerType.NoneLower;

    /// <summary>Whether the mount is backed by lisafs.</summary>
    public bool ShouldUseLisafs() => Lower == GoferMountConfLowerType.Lisafs;

    /// <summary>Whether the mount is backed by EROFS.</summary>
    public bool ShouldUseErofs() => Lower == GoferMountConfLowerType.Erofs;

    private bool Valid() =>
        Lower < GoferMountConfLowerType.LowerMax && Upper < GoferMountConfUpperType.UpperMax &&
        (Lower != GoferMountConfLowerType.NoneLower || Upper != GoferMountConfUpperType.NoOverlay);
}

/// <summary>A flag value holding a list of gofer mount configs (Go: GoferMountConfFlags).</summary>
public sealed class GoferMountConfFlags : List<GoferMountConf>, Flag.IGetter
{
    /// <summary>The flag form: each config's form, joined by commas.</summary>
    public string String() => string.Join(',', this.Select(c => c.ToString()));

    /// <summary>The flag value itself.</summary>
    public object? Get() => this;

    /// <summary>Returns the configs.</summary>
    public List<GoferMountConf> GetArray() => this;

    /// <summary>Appends the comma-separated configs of s. Returns the error, or null.</summary>
    public Exception? Set(string s)
    {
        foreach (string conf in s.Split(','))
        {
            var confVal = new GoferMountConf();
            if (confVal.Set(conf) is { } err)
            {
                return new FlagException($"invalid GoferMountConf value ({conf}): {err}");
            }
            Add(confVal);
        }
        return null;
    }
}
