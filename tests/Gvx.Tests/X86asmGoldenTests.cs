// Replays tests/golden/systrap/x86decode.txt (oracle/systrapshadow/emit_amd.go)
// for the port of golang.org/x/arch/x86/x86asm and decodeX86 of
// pkg/sentry/platform/systrap/x86decode_xplat.go.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Platform.Systrap;
using Gvx.X86asm;

namespace Gvx.Tests;

public sealed class X86asmGoldenTests
{
    internal static string FmtArg(in Arg a) => a.Kind switch
    {
        ArgKind.None => "-",
        ArgKind.Reg => $"R{(byte)a.Reg}",
        ArgKind.Mem => $"M{(byte)a.Mem.Segment}.{(byte)a.Mem.Base}.{a.Mem.Scale}.{(byte)a.Mem.Index}.{a.Mem.Disp}",
        ArgKind.Imm => $"I{a.Imm}",
        _ => $"L{a.Rel}",
    };

    internal static string FmtInst(in Inst inst, DecodeError err)
    {
        var sb = new StringBuilder();
        string e = err == DecodeError.None ? "ok" : X86.ErrorText(err).Replace(' ', '_');
        sb.Append(CultureInfo.InvariantCulture, $"{e} {inst.Len} {(uint)inst.Op} {inst.Opcode:x} {inst.Mode} {inst.AddrSize} {inst.DataSize} {inst.MemBytes} {inst.PCRel} {inst.PCRelOff} ");
        sb.Append(inst.Broadcast ? '1' : '0').Append(inst.Zeroing ? '1' : '0').Append(inst.SAE ? '1' : '0').Append(inst.Rounding);
        sb.Append(" p");
        int np = 14;
        while (np > 0 && inst.Prefix[np - 1] == 0)
        {
            np--;
        }
        for (int i = 0; i < np; i++)
        {
            sb.Append(',').Append(inst.Prefix[i].ToString("x", CultureInfo.InvariantCulture));
        }
        sb.Append(" a");
        int na = 6;
        while (na > 0 && inst.Args[na - 1].IsNone)
        {
            na--;
        }
        for (int i = 0; i < na; i++)
        {
            sb.Append(',').Append(FmtArg(inst.Args[i]));
        }
        return sb.ToString();
    }

    internal static byte[] CodeCorpus()
    {
        string refs = Path.GetFullPath(Path.Combine(Golden.PathOf(), "..", "..", ".references"));
        byte[] vdso = ElfText(File.ReadAllBytes(Path.Combine(refs, "pkg", "sentry", "loader", "vdsodata", "vdso_amd64.so")));
        byte[] blob = File.ReadAllBytes(Path.Combine(refs, "pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.amd64.bin"));
        return [.. vdso, .. blob];
    }

    // ElfText returns the .text section of a 64-bit little-endian ELF file.
    private static byte[] ElfText(byte[] f)
    {
        ReadOnlySpan<byte> s = f;
        ulong shoff = BitConverter.ToUInt64(f, 0x28);
        int shentsize = BitConverter.ToUInt16(f, 0x3A);
        int shnum = BitConverter.ToUInt16(f, 0x3C);
        int shstrndx = BitConverter.ToUInt16(f, 0x3E);
        int strOff = (int)BitConverter.ToUInt64(f, (int)shoff + (shstrndx * shentsize) + 0x18);
        for (int i = 0; i < shnum; i++)
        {
            int h = (int)shoff + (i * shentsize);
            int nameOff = strOff + (int)BitConverter.ToUInt32(f, h);
            int end = s[nameOff..].IndexOf((byte)0);
            if (Encoding.ASCII.GetString(f, nameOff, end) == ".text")
            {
                int off = (int)BitConverter.ToUInt64(f, h + 0x18);
                int size = (int)BitConverter.ToUInt64(f, h + 0x20);
                return f[off..(off + size)];
            }
        }
        throw new InvalidDataException("no .text");
    }

    [Fact]
    public void Decode()
    {
        string[] lines = Golden.Lines("systrap", "x86decode.txt");
        byte[] corpus = CodeCorpus();
        int corpusOff = 0;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ', 4);
            switch (f[0])
            {
                case "d":
                    {
                        byte[] code = Convert.FromHexString(f[1]);
                        string[] g = line.Split(' ', 4);
                        DecodeError err = X86.Decode(code, int.Parse(g[2], CultureInfo.InvariantCulture), out Inst inst);
                        Assert.Equal(line, $"d {f[1]} {g[2]} {FmtInst(inst, err)}");
                        break;
                    }
                case "x":
                    {
                        byte[] code = Convert.FromHexString(f[1]);
                        DecodeError err = X86Decode.Decode(code, out Inst inst);
                        Assert.Equal(line, $"x {f[1]} {FmtInst(inst, err)}");
                        break;
                    }
                case "corpus":
                    Assert.Equal(corpus.Length, int.Parse(f[1], CultureInfo.InvariantCulture));
                    break;
                case "c":
                    {
                        DecodeError err = X86Decode.Decode(corpus.AsSpan(corpusOff), out Inst inst);
                        Assert.Equal(line, $"c {FmtInst(inst, err)}");
                        corpusOff++;
                        break;
                    }
                case "mode":
                    {
                        DecodeError err = X86.Decode([0x90], 8, out Inst inst);
                        Assert.Equal(line, $"mode {FmtInst(inst, err)}");
                        break;
                    }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        Assert.Equal(corpus.Length, corpusOff);
    }

    [Fact]
    public void DecodeDoesNotAllocate()
    {
        byte[] corpus = CodeCorpus();
        X86Decode.Decode(corpus, out _);
        long sum = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int off = 0; off < corpus.Length;)
            {
                X86Decode.Decode(corpus.AsSpan(off), out Inst inst);
                sum += (long)inst.Op;
                off += Math.Max(inst.Len, 1);
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0, sum);
    }
}
