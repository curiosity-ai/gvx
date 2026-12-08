// Replays tests/golden/hvcommon/hvcommon.txt, produced by
// oracle/golden_hvcommon.go from pkg/sentry/platform/hvcommon.

using System.Globalization;
using System.Security.Cryptography;
using Gvx.Abi;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Tests;

public sealed class HvcommonGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static long I(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string Acc(AccessType at) => $"{(at.Read ? 'r' : '-')}{(at.Write ? 'w' : '-')}{(at.Execute ? 'x' : '-')}";

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string Words(IEnumerable<uint> ws) => string.Join(',', ws);

    private static string Enc(string name, long a, long b, long c, ushort imm, SysReg sr, long shift)
    {
        try
        {
            uint v = name switch
            {
                "HVC" => HV.HVC(imm),
                "BRK" => HV.BRK(imm),
                "MRS" => HV.MRS(a, sr),
                "MSR" => HV.MSR(sr, a),
                "MOVZShift" => HV.MOVZShift(a, imm, shift),
                "MOVZW" => HV.MOVZW(a, imm),
                "MOVK" => HV.MOVK(a, imm, shift),
                "MOVReg" => HV.MOVReg(a, b % 32),
                "BR" => HV.BR(a),
                "BLR" => HV.BLR(a),
                "B" => HV.B(c * 97),
                "CBZ" => HV.CBZ(a, c),
                "TBZ" => HV.TBZ(a, b, c),
                "TBNZ" => HV.TBNZ(a, b, c),
                "STPX" => HV.STPX(a, b % 32, (a + 1) % 32, c),
                "LDPX" => HV.LDPX(a, b % 32, (a + 1) % 32, c),
                "STPQ" => HV.STPQ(a, b % 32, (a + 1) % 32, c),
                "LDPQ" => HV.LDPQ(a, b % 32, (a + 1) % 32, c),
                "STRX" => HV.STRX(a, b % 32, c),
                "LDRX" => HV.LDRX(a, b % 32, c),
                "STRW" => HV.STRW(a, b % 32, c),
                "LDRW" => HV.LDRW(a, b % 32, c),
                "STPXSP" => HV.STPXSP(a, b % 32, c),
                _ => HV.LDRWSP(a, c),
            };
            return v.ToString(CultureInfo.InvariantCulture);
        }
        catch (ArgumentOutOfRangeException e)
        {
            return "panic " + e.Message[..e.Message.IndexOf(" (Parameter", StringComparison.Ordinal)];
        }
    }

    [Fact]
    public void MatchesGo()
    {
        var custom = new IDRegisters
        {
            MIDR = HV.HVFMIDREL1,
            PFR0 = ulong.MaxValue,
            ISAR0 = ulong.MaxValue,
            ISAR1 = ulong.MaxValue,
            MMFR2 = ulong.MaxValue,
            Counter = () => 42,
        };
        int n = 0;
        foreach (string line in Golden.Lines("hvcommon", "hvcommon.txt"))
        {
            n++;
            string[] f = line.Split(' ');
            int arrow = line.IndexOf(" =>", StringComparison.Ordinal);
            string head = arrow >= 0 ? line[..arrow] : line;
            string got;
            switch (f[0])
            {
                case "x86":
                    try
                    {
                        SignalInfo sig = HV.ClassifyX86Exception(U(f[1]), U(f[2]), U(f[3]), U(f[4]), out AccessType at, out bool hasAddr, out ulong addr);
                        got = $"{head} => {sig.Signo} {sig.Code} {sig.Addr()} {Acc(at)} {B(hasAddr)} {addr}";
                    }
                    catch (InvalidOperationException e)
                    {
                        got = $"{head} => err {e.Message}";
                    }
                    break;
                case "errcode":
                    got = $"{head} => {B(HV.VectorHasErrorCode(I(f[1])))}";
                    break;
                case "tss":
                {
                    byte[] tss = new byte[HV.TSSSize + 8];
                    Array.Fill(tss, (byte)0xAA);
                    HV.FillTSS(tss, U(f[1]));
                    got = $"{head} => {Hex(tss)}";
                    break;
                }
                case "gate":
                {
                    byte[] g = new byte[16];
                    HV.IDTGate(U(f[1]), I(f[2]), g);
                    got = $"{head} => {Hex(g)}";
                    break;
                }
                case "app":
                {
                    var b = new List<byte> { 0x90 };
                    long reg = I(f[2]);
                    uint disp = (uint)U(f[3]);
                    switch (f[1])
                    {
                        case "0": HV.AppendSwapgs(b); break;
                        case "1": HV.AppendHlt(b); break;
                        case "2": HV.AppendIretq(b); break;
                        case "3": HV.AppendGSOperand(b, (byte)reg, disp); break;
                        case "4": HV.AppendMovToGS(b, reg, disp); break;
                        case "5": HV.AppendMovFromGS(b, reg, disp); break;
                        default: HV.AppendPushGS(b, disp); break;
                    }
                    got = $"{head} => {Hex(b.ToArray())}";
                    break;
                }
                case "reserve":
                    got = $"{head} => {HV.ReserveForMap(U(f[1]))}";
                    break;
                case "sysregs":
                    got = "sysregs " + string.Join(' ', new[]
                    {
                        HV.SysRegSPEL0, HV.SysRegELREL1, HV.SysRegSPSREL1, HV.SysRegTPIDREL0, HV.SysRegFAREL1, HV.SysRegESREL1,
                        HV.SysRegFPSR, HV.SysRegFPCR, HV.SysRegTTBR0EL1,
                    }.Select(s => s.Value));
                    break;
                case "sysreg":
                    got = $"{head} => {HV.MakeSysReg((uint)U(f[1]), (uint)U(f[2]), (uint)U(f[3]), (uint)U(f[4]), (uint)U(f[5])).Value}";
                    break;
                case "enc":
                    got = $"{head} => {Enc(f[1], I(f[2]), I(f[3]), I(f[4]), (ushort)U(f[5]), new SysReg((uint)U(f[6])), I(f[7]))}";
                    break;
                case "movconst":
                    got = $"{head} => {Words(HV.MovConst(I(f[1]), U(f[2])))} {Words(HV.MovConstCompact(I(f[1]), U(f[2])))}";
                    break;
                case "esr":
                {
                    ulong esr = U(f[1]), far = U(f[2]);
                    A64ExitKind kind = HV.DecodeA64SyncException(esr, far, U(f[3]), U(f[4]), out SignalInfo? sig, out AccessType at);
                    string ss = sig is { } s ? $"{s.Signo}/{s.Code}/{s.Addr()}" : "-";
                    got = $"{head} => {(byte)kind} {ss} {Acc(at)} {HV.ESREC(esr)} {HV.ESRFSC(esr)} {HV.UntagA64UserAddr(far)} {Acc(HV.ESRAccessType(esr))}";
                    break;
                }
                case "page":
                {
                    var o = new A64StubOptions
                    {
                        SpillFP = f[1] == "true",
                        OffVRegs = 0x200,
                        OffFPSR = 0x400,
                        OffFPCR = 0x408,
                        WriteExitReason = f[2] == "true",
                        OffExitReason = 0x130,
                        ExitException = (ushort)U(f[3]),
                        ReloadTTBR0 = f[4] == "true",
                        OffRoot = 0x418,
                        OffFlags = 0x420,
                        ExitLoadAddress = U(f[5]),
                    };
                    byte[] page = HV.BuildA64VectorPage(o, out int exitOff, out int reloadOff, out int reloadEnd);
                    got = $"{head} => {Hex(SHA256.HashData(page))} {exitOff} {reloadOff} {reloadEnd}";
                    break;
                }
                case "tcr":
                    got = $"{head} => {HV.TCR(U(f[1]))}";
                    break;
                case "iss":
                {
                    SysRegISS iss = HV.DecodeSysRegISS(U(f[1]));
                    IDRegisters ids = f[2] == "1" ? custom : HV.DefaultIDRegisters();
                    bool ok = ids.EmulateSysRegRead(iss, out ulong v);
                    got = $"{head} => {B(iss.Read)} {iss.Rt} {iss.Op0} {iss.Op1} {iss.CRn} {iss.CRm} {iss.Op2} {iss.Key()} {v} {B(ok)}";
                    break;
                }
                case "mrs":
                {
                    bool ok = HV.DecodeMRSSysRegISS((uint)U(f[1]), out SysRegISS iss);
                    got = $"{head} => {B(ok)} {B(iss.Read)} {iss.Rt} {iss.Op0} {iss.Op1} {iss.CRn} {iss.CRm} {iss.Op2}";
                    break;
                }
                default:
                    got = "<unknown>";
                    break;
            }
            Assert.True(line == got, $"line {n}\nwant: {line}\ngot:  {got}");
        }
    }
}
