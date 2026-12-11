// Replays tests/golden/ebpfelf/objects.txt (oracle/golden_ebpfelf.go):
// github.com/cilium/ebpf's parse of every eBPF object the xdp build embeds,
// against the port's loader subset (src/Gvx.Host/Xdp/Ebpf).

using System.Globalization;
using Gvx.Xdp.Ebpf;

namespace Gvx.Tests;

public sealed class EbpfElfGoldenTests
{
    [Fact]
    public void ObjectsMatchCilium()
    {
        string[] lines = Golden.Lines("ebpfelf", "objects.txt");
        var got = new List<string>();
        for (int i = 0; i < lines.Length;)
        {
            Assert.StartsWith("object ", lines[i]);
            string name = lines[i]["object ".Length..];
            got.Add(lines[i]);
            got.Add(lines[i + 1]);
            byte[] elf = Convert.FromHexString(lines[i + 1]["elf ".Length..]);
            Assert.Equal(elf, EmbeddedObject(name));
            CollectionSpec spec = CollectionSpec.Load(elf);
            var fds = new Dictionary<string, int>(StringComparer.Ordinal);
            int k = 0;
            foreach ((string n, MapSpec m) in spec.Maps.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                fds[n] = 100 + k++;
                got.Add($"map {n} name={m.Name} type={(uint)m.Type} key={m.KeySize} value={m.ValueSize} max={m.MaxEntries} flags={m.Flags} extra={Convert.ToHexStringLower(m.Extra ?? [])}");
            }
            foreach ((string n, ProgramSpec p) in spec.Programs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                got.Add($"prog {n} name={p.Name} section={p.SectionName} type={(uint)p.Type} attach={p.AttachType} flags={p.Flags} license={GoText.Quote(p.License)} version={p.KernelVersion} insns={p.InstructionCount}");
                foreach ((int slot, string map) in p.MapReferences)
                {
                    got.Add(string.Create(CultureInfo.InvariantCulture, $"ref {slot} {map}"));
                }
                got.Add($"code {Convert.ToHexStringLower(p.Marshal(m => fds[m]))}");
            }
            i += 2;
            while (i < lines.Length && !lines[i].StartsWith("object ", StringComparison.Ordinal))
            {
                i++;
            }
        }
        Assert.Equal(lines, got);
    }

    // The port embeds the same objects as the Go packages (go:embed).
    private static byte[] EmbeddedObject(string path) => path switch
    {
        "runsc/sandbox/bpf/af_xdp_ebpf.o" => Gvx.Runsc.Sandbox.Bpf.Bpf.AFXDPProgram.ToArray(),
        "runsc/sandbox/bpf/tunnel_veth_ebpf.o" => Gvx.Runsc.Sandbox.Bpf.Bpf.TunnelVethProgram.ToArray(),
        _ => Gvx.Tools.Xdp.Cmd.Objects.Get(Path.GetFileName(path)).ToArray(),
    };

    [Fact]
    public void RejectsWhatTheSubsetDoesNotSupport()
    {
        Assert.Throws<EbpfException>(() => CollectionSpec.Load([1, 2, 3]));
        byte[] elf = Gvx.Tools.Xdp.Cmd.Objects.Get("drop_ebpf.o").ToArray();
        // A non-BPF machine.
        byte[] bad = (byte[])elf.Clone();
        bad[18] = 62;
        Assert.Throws<EbpfException>(() => CollectionSpec.Load(bad));
    }
}
