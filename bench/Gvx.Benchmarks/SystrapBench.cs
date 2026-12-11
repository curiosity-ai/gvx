using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Platform.Systrap;
using Gvx.X86asm;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_systrap_test.go: x86 decode sweeps and the amd64
// patcher scan over the .text of the amd64 vDSO followed by the amd64
// sysmsg signal handler.

[Config(typeof(PortConfig))]
public class SystrapBench
{
    private byte[] _code = [];

    [GlobalSetup]
    public void Setup()
    {
        string refs = Data.Golden("..", "..", ".references", "pkg", "sentry");
        byte[] vdso = ElfText(File.ReadAllBytes(Path.Combine(refs, "loader", "vdsodata", "vdso_amd64.so")));
        byte[] blob = File.ReadAllBytes(Path.Combine(refs, "platform", "systrap", "sysmsg", "sighandler.built-in.amd64.bin"));
        _code = [.. vdso, .. blob];
    }

    private static byte[] ElfText(byte[] f)
    {
        int shoff = (int)BitConverter.ToUInt64(f, 0x28);
        int shentsize = BitConverter.ToUInt16(f, 0x3A);
        int shnum = BitConverter.ToUInt16(f, 0x3C);
        int shstrndx = BitConverter.ToUInt16(f, 0x3E);
        int strOff = (int)BitConverter.ToUInt64(f, shoff + (shstrndx * shentsize) + 0x18);
        for (int i = 0; i < shnum; i++)
        {
            int h = shoff + (i * shentsize);
            int nameOff = strOff + (int)BitConverter.ToUInt32(f, h);
            int end = f.AsSpan(nameOff).IndexOf((byte)0);
            if (Encoding.ASCII.GetString(f, nameOff, end) == ".text")
            {
                int off = (int)BitConverter.ToUInt64(f, h + 0x18);
                int size = (int)BitConverter.ToUInt64(f, h + 0x20);
                return f[off..(off + size)];
            }
        }
        throw new InvalidDataException("no .text");
    }

    [Benchmark(Description = "Systrap/X86DecodeStream")]
    public int X86DecodeStream()
    {
        byte[] code = _code;
        int n = 0;
        for (int off = 0; off < code.Length;)
        {
            int l = X86Decode.Decode(code.AsSpan(off), out Inst inst) == DecodeError.None ? inst.Len : 0;
            off += Math.Max(l, 1);
            n++;
        }
        return n;
    }

    [Benchmark(Description = "Systrap/ScanAMD64Page")]
    public int ScanAMD64Page()
    {
        ReadOnlySpan<byte> code = _code;
        return PatcherAmd64.ScanGS(code[..64], code.Slice(64, 4096), code.Slice(64 + 4096, 15), true).Count;
    }
}
