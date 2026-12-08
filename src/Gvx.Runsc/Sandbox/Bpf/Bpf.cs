// Port of runsc/sandbox/bpf/bpf.go.

namespace Gvx.Runsc.Sandbox.Bpf;

/// <summary>Compiled eBPF programs as bytes (Go package <c>bpf</c>, which embeds the objects).</summary>
public static class Bpf
{
    private static byte[] Load(string name)
    {
        using Stream s = typeof(Bpf).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"missing embedded {name}");
        var b = new byte[s.Length];
        s.ReadExactly(b);
        return b;
    }

    private static readonly Lazy<byte[]> s_afxdp = new(() => Load("af_xdp_ebpf.o"));
    private static readonly Lazy<byte[]> s_tunnelVeth = new(() => Load("tunnel_veth_ebpf.o"));

    /// <summary>Redirects every packet of a device to a single AF_XDP socket.</summary>
    public static ReadOnlySpan<byte> AFXDPProgram => s_afxdp.Value;

    /// <summary>Redirects every packet to leave through another device.</summary>
    public static ReadOnlySpan<byte> TunnelVethProgram => s_tunnelVeth.Value;
}
