// Port of pkg/hostarch/access_type.go and memory_type.go.

namespace Gvx;

/// <summary>Memory access permissions (hostarch.AccessType).</summary>
public readonly record struct AccessType(bool Read, bool Write, bool Execute)
{
    // Linux PROT_* values; identical on every supported host ABI.
    public const int ProtRead = 0x1;
    public const int ProtWrite = 0x2;
    public const int ProtExec = 0x4;

    // Go names the single-permission values Read, Write, and Execute. Those
    // names are taken by the properties here, so the port adds an "Only" suffix.
    public static readonly AccessType NoAccess = default;
    public static readonly AccessType ReadOnly = new(true, false, false);
    public static readonly AccessType WriteOnly = new(false, true, false);
    public static readonly AccessType ExecuteOnly = new(false, false, true);
    public static readonly AccessType ReadWrite = new(true, true, false);
    public static readonly AccessType ReadExecute = new(true, false, true);
    public static readonly AccessType AnyAccess = new(true, true, true);

    public bool Any() => Read || Write || Execute;

    public int Prot() => (Read ? ProtRead : 0) | (Write ? ProtWrite : 0) | (Execute ? ProtExec : 0);

    public bool SupersetOf(AccessType other) =>
        !(!Read && other.Read) && !(!Write && other.Write) && !(!Execute && other.Execute);

    public AccessType Intersect(AccessType o) => new(Read && o.Read, Write && o.Write, Execute && o.Execute);

    public AccessType Union(AccessType o) => new(Read || o.Read, Write || o.Write, Execute || o.Execute);

    /// <summary>Write or execute access implies read access on every supported MMU.</summary>
    public AccessType Effective() => Write || Execute ? this with { Read = true } : this;

    public override string ToString() => string.Create(3, this, static (span, a) =>
    {
        span[0] = a.Read ? 'r' : '-';
        span[1] = a.Write ? 'w' : '-';
        span[2] = a.Execute ? 'x' : '-';
    });
}

/// <summary>Host memory caching type (hostarch.MemoryType).</summary>
public enum MemoryType : byte
{
    WriteBack,
    WriteCombine,
    Uncached,
    NumMemoryTypes,
}

public static class MemoryTypeExtensions
{
    public static string ToGoString(this MemoryType mt) => mt switch
    {
        MemoryType.WriteBack => "WriteBack",
        MemoryType.WriteCombine => "WriteCombine",
        MemoryType.Uncached => "Uncached",
        _ => ((byte)mt).ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    public static string ShortString(this MemoryType mt) => mt switch
    {
        MemoryType.WriteBack => "WB",
        MemoryType.WriteCombine => "WC",
        MemoryType.Uncached => "UC",
        _ => ((byte)mt).ToString("00", System.Globalization.CultureInfo.InvariantCulture),
    };
}
