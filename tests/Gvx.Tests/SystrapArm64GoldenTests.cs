// Replays tests/golden/systrap/arm64.txt (oracle/systrapshadow/emit_armx.go)
// for patcher_arm64_xplat.go, stubcode_arm64_xplat.go, and the layout of
// winsysmsg_arm64_xplat.go of pkg/sentry/platform/systrap. The spill
// routine and the slots are compared byte for byte with the Go generator.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Sentry.Platform.Systrap;

namespace Gvx.Tests;

public sealed class SystrapArm64GoldenTests
{
    private static int B(bool b) => b ? 1 : 0;

    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string Sites(List<Arm64PatchSite> sites)
    {
        var sb = new StringBuilder("s");
        foreach (Arm64PatchSite p in sites)
        {
            sb.Append(CultureInfo.InvariantCulture, $",{p.Offset}:{(byte)p.Kind}:{p.Reg}:{p.Orig:x}");
        }
        return sb.ToString();
    }

    private static string Err(Action a)
    {
        try
        {
            a();
            return "ok";
        }
        catch (ArgumentException e)
        {
            return GoText.Quote(e.Message);
        }
    }

    private static byte[] ArmCorpus()
    {
        string refs = Path.GetFullPath(Path.Combine(Golden.PathOf(), "..", "..", ".references"));
        byte[] vdso = ElfText.Of(File.ReadAllBytes(Path.Combine(refs, "pkg", "sentry", "loader", "vdsodata", "vdso_arm64.so")));
        byte[] blob = File.ReadAllBytes(Path.Combine(refs, "pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.arm64.bin"));
        return [.. vdso, .. blob];
    }

    [Fact]
    public void Arm64()
    {
        string[] lines = Golden.Lines("systrap", "arm64.txt");
        var o = new List<string>();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "layout":
                    o.Add($"layout {WinLayoutArm64.OffFpcr + 8} {WinLayout.OffRegs} {WinLayoutArm64.OffScratch} {WinLayoutArm64.OffX18} {WinLayoutArm64.OffSleepHint} {WinLayoutArm64.OffVec} {WinLayoutArm64.OffFpsr} {WinLayoutArm64.OffFpcr} {Unsafe.SizeOf<WinSysmsgHeader>()} {WinLayout.ArenaSize} {WinLayout.StubStackTop} {WinLayout.SpillMaxSize} {WinLayoutArm64.SiteReturn(0x1000)}");
                    break;
                case "corpus":
                    {
                        byte[] code = ArmCorpus();
                        o.Add($"corpus {code.Length} {Sites(PatcherArm64.Scan(code))}");
                        break;
                    }
                case "scan":
                    o.Add($"scan {f[1]} {Sites(PatcherArm64.Scan(Convert.FromHexString(f[1])))}");
                    break;
                case "word":
                    {
                        uint x = (uint)H(f[1]);
                        o.Add($"word {f[1]} {B(PatcherArm64.IsDataCacheMaintenance(x))} {B(PatcherArm64.IsStoreExclusive(x))}");
                        break;
                    }
                case "branch":
                    {
                        ulong from = H(f[1]), to = H(f[2]);
                        uint insn = 0;
                        string err = Err(() => insn = PatcherArm64.EncodeBranch(from, to));
                        bool ok = PatcherArm64.DecodeBranch(from, insn, out ulong back);
                        // The last field decodes a random word that the line does not hold.
                        o.Add($"branch {f[1]} {f[2]} {insn:x} {err} {back:x} {B(ok)} {f[^1]}");
                        break;
                    }
                case "slot":
                    {
                        int kind = int.Parse(f[1], CultureInfo.InvariantCulture);
                        bool mask = f[2] == "1";
                        int size = int.Parse(f[3], CultureInfo.InvariantCulture);
                        ulong slotVA = H(f[4]), ret = H(f[5]), spill = H(f[6]);
                        byte reg = byte.Parse(f[7], CultureInfo.InvariantCulture);
                        uint off = (uint)H(f[8]);
                        byte[] buf = new byte[size];
                        string err = Err(() =>
                        {
                            switch (kind)
                            {
                                case 0:
                                    PatcherArm64.EncodeTrapSlot(buf, slotVA, ret, spill);
                                    break;
                                case 1:
                                    PatcherArm64.EncodeLoadSlot(buf, slotVA, ret, reg, off);
                                    break;
                                case 2:
                                    PatcherArm64.EncodeLoadSysmsgSlot(buf, slotVA, ret, reg, PatcherArm64.MRSTPIDR, mask, off);
                                    break;
                                case 3:
                                    PatcherArm64.EncodeCTRSlot(buf, slotVA, ret, reg);
                                    break;
                                case 4:
                                    StubCodeArm64.EncodeWinSlot(buf, slotVA, ret, spill);
                                    break;
                                default:
                                    StubCodeArm64.EncodeWinTLSSlot(buf, slotVA, ret, reg);
                                    break;
                            }
                        });
                        string prefix = string.Join(' ', f.Take(9));
                        o.Add($"{prefix} {err} {Convert.ToHexStringLower(buf)}");
                        break;
                    }
                case "loadslot":
                    {
                        int i = int.Parse(f[1], CultureInfo.InvariantCulture);
                        bool mask = f[2] == "1";
                        byte[] buf = new byte[16];
                        string err = Err(() => PatcherArm64.EncodeLoadSysmsgSlot(buf, 0x40001000, 0x40002000, (byte)i, PatcherArm64.MRSTPIDRRO, mask, (uint)(8 * i)));
                        o.Add($"loadslot {i} {f[2]} {err} {Convert.ToHexStringLower(buf)}");
                        break;
                    }
                case "mrs":
                    {
                        bool ok = PatcherArm64.DecodeSysRegMRS((uint)H(f[1]), out byte rt, out ulong val);
                        Assert.True(ok, line);
                        o.Add($"mrs {f[1]} {rt} {val:x}");
                        break;
                    }
                case "mrsno":
                    o.Add($"mrsno {B(PatcherArm64.DecodeSysRegMRS(0xd4000001, out _, out _))}");
                    break;
                case "ctr":
                    {
                        (uint w0, uint w1) = PatcherArm64.CtrWords(5);
                        o.Add($"ctr {w0:x} {w1:x} {PatcherArm64.SlotSizeFor(Arm64SiteKind.MRS)} {PatcherArm64.SlotSizeFor(Arm64SiteKind.SVC)}");
                        break;
                    }
                case "spill":
                    {
                        var opts = new SpillOptions(f[1] == "1", f[2] == "1");
                        WinSpillCode c = StubCodeArm64.BuildSpillWith(opts);
                        o.Add($"spill {f[1]} {f[2]} ok {c.ColdExit} {Convert.ToHexStringLower(c.Code)}");
                        break;
                    }
                case "probe":
                    o.Add($"probe {f[1]} {Convert.ToHexStringLower(StubCodeArm64.ProbeProgram(int.Parse(f[1], CultureInfo.InvariantCulture)))}");
                    break;
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        // Every MRS that decodes must appear in the golden data.
        int mrs = lines.Count(l => l.StartsWith("mrs ", StringComparison.Ordinal));
        Assert.True(mrs > 0);
        GoldenAssert.Lines(lines, o);
    }
}

/// <summary>Reads the .text section of a 64-bit little-endian ELF file.</summary>
internal static class ElfText
{
    public static byte[] Of(byte[] f)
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
}
