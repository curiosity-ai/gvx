// Replays tests/golden/ring0/{amd64,arm64}.txt, produced by
// oracle/golden_ring0.go from shadow builds of pkg/ring0. Addresses differ
// per run, so CPU lines hold offsets relative to the kernel entry.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Cpuid.Amd64;
using Gvx.Ring0;
using Gvx.Ring0.Amd64;
using A64 = Gvx.Ring0.Arm64;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class Ring0Collection
{
    public const string Name = "ring0 and page table globals";
}

[Collection(Ring0Collection.Name)]
public sealed class Ring0GoldenTests
{
    private const ulong ShadowXCR0 = 0x2ff | (1 << 9) | (1 << 17) | (1 << 18);

    private static readonly Feature[] Features =
    [
        Feature.X86FeatureSMEP, Feature.X86FeatureSMAP, Feature.X86FeatureUMIP, Feature.X86FeaturePCID,
        Feature.X86FeatureXSAVE, Feature.X86FeatureOSXSAVE, Feature.X86FeatureXSAVEOPT, Feature.X86FeatureFSGSBase,
        Feature.X86FeatureLA57,
    ];

    private static string B(bool b) => b ? "true" : "false";

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static FeatureSet Fs(uint vbits, uint pbits, int mask)
    {
        var s = new Static();
        s.Set(new In(0), new Out(0xd, 0, 0, 0));
        s.Set(new In(0x80000000), new Out(0x80000008, 0, 0, 0));
        s.Set(new In(0x80000008), new Out((vbits << 8) | pbits, 0, 0, 0));
        s.Set(new In(0xd), new Out(0x2e7, 0, 0, 0));
        for (int i = 0; i < Features.Length; i++)
        {
            if ((mask & (1 << i)) != 0)
            {
                s = s.Add(Features[i]);
            }
        }
        return s.ToFeatureSet();
    }

    private static string Globals(string tag)
    {
        var c = new CPU();
        return $"{tag} {R0.VirtualAddressBits} {R0.PhysicalAddressBits} {R0.UserspaceSize} {R0.MaximumUserAddress} {R0.KernelStartAddress} " +
            $"{B(R0.HasSMEP)} {B(R0.HasSMAP)} {B(R0.HasUMIP)} {B(R0.HasPCID)} {B(R0.HasXSAVEOPT)} {B(R0.HasXSAVE)} {B(R0.HasFSGSBASE)} {B(R0.HasLA57)} " +
            $"{R0.ValidXCR0Mask} {R0.LocalXCR0} {c.CR0()} {c.CR4()} {c.EFER()}";
    }

    private static List<string> CpuLines()
    {
        // fpu.NewState in CPU.Init sizes its buffer from the host, as in the oracle.
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        R0.PhysicalAddressBits = 0;
        R0.Init(Fs(48, 46, (1 << Features.Length) - 1));
        var k = new Kernel();
        k.Init(3, R0.HandlerVectors.ToDictionary(v => v, _ => 0UL));
        var o = new List<string>();
        Span<Gate64> idt = k.IDTGates;
        for (int v = 0; v < idt.Length; v++)
        {
            Gate64 g = idt[v];
            if (!g.Equals(default))
            {
                o.Add($"idtgate {v} {g.Word(0)} {g.Word(1)} {g.Word(2)} {g.Word(3)}");
            }
        }
        for (int id = 0; id < 3; id++)
        {
            var c = new CPU();
            c.Init(k, id, null);
            ulong ent = R0.KernelAddr(c.EntryAddress);
            Span<SegmentDescriptor> gdt = c.GdtSpan;
            for (int i = 0; i < R0.SegLast; i++)
            {
                if (i is R0.SegTss or R0.SegTssHi)
                {
                    continue;
                }
                o.Add($"gdt {id} {i} {gdt[i].Word0} {gdt[i].Word1}");
            }
            (ulong tssBase, ushort tssLimit, int descIdx) = c.TSS();
            SegmentDescriptor desc = gdt[descIdx];
            (ulong gdtBase, ushort gdtLimit) = c.GDT();
            (ulong idtBase, ushort idtLimit) = c.IDT();
            o.Add($"tssdesc {id} {desc.Limit()} {(uint)desc.Flags()} {desc.DPL()} {B(desc.Base() == (uint)tssBase)} " +
                $"{B(gdt[R0.SegTssHi].Word0 == (uint)(tssBase >> 32))} {gdt[R0.SegTssHi].Word1} {tssLimit} {B(descIdx == R0.SegTss)} {tssBase - ent}");
            o.Add($"tables {id} {gdtBase - ent} {gdtLimit} {idtLimit} {c.StackTop() - ent} {B(idtBase == R0.KernelAddr(k.IDTAddress))}");
            ulong ist2 = c.Tss64(TaskState64.Ist2Lo);
            ulong ist3 = c.Tss64(TaskState64.Ist3Lo);
            Span<byte> e = c.KernelEntry.Span;
            ulong slot2 = BinaryPrimitives.ReadUInt64LittleEndian(e[(Layout.EntryNmiStack + (int)(ist2 - R0.KernelAddr(c.EntryAddress + Layout.EntryNmiStack)))..]);
            ulong slot3 = BinaryPrimitives.ReadUInt64LittleEndian(e[(Layout.EntryDebugStack + (int)(ist3 - R0.KernelAddr(c.EntryAddress + Layout.EntryDebugStack)))..]);
            o.Add($"stacks {id} {c.StackTopSlot - ent} {c.Tss64(TaskState64.Rsp0Lo) - ent} {c.Tss64(TaskState64.Ist1Lo) - ent} {ist2 - ent} {ist3 - ent} " +
                $"{B(slot2 == ent)} {B(slot3 == ent)} {c.IoPerm}");
            ref Gvx.Abi.Amd64.PtraceRegs r = ref c.Registers();
            o.Add($"regs {id} {r.Cs} {r.Ds} {r.Es} {r.Ss} {r.Fs} {r.Gs} {r.Eflags} {B(c.HasXSAVE)} {B(c.HasXSAVEOPT)} {B(c.HasFSGSBASE)} {c.Xcr0Eax} true");
            c.ClearErrorCode();
            (ulong code, bool user) = c.ErrorCode();
            c.EnableVMCALL();
            ulong on = c.EnableVMCALLValue;
            c.DisableVMCALL();
            o.Add($"cpustate {id} {code} {B(user)} {c.Vector()} {c.FaultAddr()} {on} {c.EnableVMCALLValue}");
        }
        var pc = new CPU();
        pc.Init(k, 0, null);
        o.Add($"prefault {pc.PrefaultIDT()}");

        var page = new byte[4096];
        bool small = !BluepillCommPage.TryOverlay(page.AsMemory(0, 100), out _);
        bool ok = BluepillCommPage.TryOverlay(page, out BluepillCommPage cp);
        o.Add($"overlay {B(small)} {B(ok)}");
        cp.SetPendingInterrupt();
        byte before = page[BluepillCommPage.PendingInterruptOffset];
        bool first = cp.ConsumePendingInterrupt();
        bool second = cp.ConsumePendingInterrupt();
        o.Add($"pending {before} {B(first)} {B(second)} {page[BluepillCommPage.PendingInterruptOffset]}");
        return o;
    }

    [Fact]
    public void Amd64MatchesGo()
    {
        Func<ulong, ulong> oldXgetbv = R0.XGetBv;
        R0.XGetBv = _ => ShadowXCR0;
        try
        {
            string[] golden = [.. Golden.Lines("ring0", "amd64.txt")];
            List<string>? cpu = null;
            int cpuAt = 0;
            for (int n = 0; n < golden.Length; n++)
            {
                string line = golden[n];
                string[] f = line.Split(' ');
                string got;
                switch (f[0])
                {
                    case "sel":
                        got = $"sel {R0.Kcode} {R0.Kdata} {R0.Ucode32} {R0.Udata} {R0.Ucode64} {R0.Tss}";
                        break;
                    case "flags":
                        got = $"flags {R0.KernelFlagsSet} {R0.UserFlagsSet} {R0.KernelFlagsClear} {R0.UserFlagsClear}";
                        break;
                    case "vec":
                        got = "vec " + string.Join(' ', R0.HandlerVectors.Select(v => (ulong)v)) + $" {(ulong)Vector.Syscall}";
                        break;
                    case "sys":
                        got = $"sys {R0.SyscallExit} {R0.SyscallExitGroup} {R0.SyscallRedPill}";
                        break;
                    case "segflags":
                        got = "segflags " + string.Join(' ', Enum.GetValues<SegmentDescriptorFlags>().Select(v => (uint)v));
                        break;
                    case "cpu":
                        got = $"cpu {Layout.CpuRegisters} {Layout.CpuFpuState} {Layout.CpuArchState} {Layout.CpuHooks}";
                        break;
                    case "arch":
                        got = $"arch {Layout.ArchErrorCode} {Layout.ArchErrorType} {Layout.ArchVector} {Layout.ArchFaultAddr} {Layout.ArchKernelEntry} " +
                            $"{Layout.ArchAppGsBase} {Layout.ArchHasXSAVE} {Layout.ArchHasXSAVEOPT} {Layout.ArchHasFSGSBASE} {Layout.ArchXcr0Eax}";
                        break;
                    case "entry":
                        got = $"entry {Layout.EntrySize} {Layout.EntryScratch0} {Layout.EntryStackTop} {Layout.EntryCpuSelf} {Layout.EntryKernelCR3} " +
                            $"{Layout.EntryEnableVMCALL} {Layout.EntryGdt} {Layout.EntryTss} {Layout.EntryNmiStack} {Layout.EntryDebugStack}";
                        break;
                    case "tss":
                        got = $"tss {TaskState64.Size} {TaskState64.Rsp0Lo} {TaskState64.Rsp1Lo} {TaskState64.Rsp2Lo} {TaskState64.Ist1Lo} {TaskState64.Ist2Lo} " +
                            $"{TaskState64.Ist3Lo} {TaskState64.Ist4Lo} {TaskState64.Ist5Lo} {TaskState64.Ist6Lo} {TaskState64.Ist7Lo} {TaskState64.IoPerm}";
                        break;
                    case "idt":
                        got = $"idt {Layout.IdtSize}";
                        break;
                    case "comm":
                        got = $"comm {BluepillCommPage.Size} {BluepillCommPage.SPOffset} {BluepillCommPage.PCOffset} {BluepillCommPage.PstateOrRflagsOffset} " +
                            $"{BluepillCommPage.TLSOffset} {BluepillCommPage.FaultAddrOffset} {BluepillCommPage.FaultCodeOffset} {BluepillCommPage.VectorOffset} " +
                            $"{BluepillCommPage.ExitReasonOffset} {BluepillCommPage.PendingInterruptOffset} {BluepillCommPage.TLSUpdatedOffset} {(uint)BluepillExitReason.BluepillExitException}";
                        break;
                    case "gdesc":
                    {
                        SegmentDescriptor[] g = [R0.KernelCodeSegment, R0.KernelDataSegment, R0.UserCodeSegment32, R0.UserDataSegment, R0.UserCodeSegment64];
                        int idx = golden.Take(n).Count(l => l.StartsWith("gdesc ", StringComparison.Ordinal));
                        got = $"gdesc {g[idx].Word0} {g[idx].Word1}";
                        break;
                    }
                    case "desc":
                    {
                        var d = default(SegmentDescriptor);
                        uint b = (uint)U(f[2]), l = (uint)U(f[3]);
                        long dpl = (long)U(f[4]);
                        var flags = (SegmentDescriptorFlags)U(f[5]);
                        switch (f[1])
                        {
                            case "0": d.Set(b, l, dpl, flags); break;
                            case "1": d.SetCode32(b, l, dpl); break;
                            case "2": d.SetCode64(b, l, dpl); break;
                            case "3": d.SetData(b, l, dpl); break;
                            case "4": d.SetHi(b); break;
                            default: d.Set(b, l, dpl, flags); d.SetNull(); break;
                        }
                        got = $"desc {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} => {d.Word0} {d.Word1} {d.Base()} {d.Limit()} {(uint)d.Flags()} {d.DPL()}";
                        break;
                    }
                    case "gate":
                    {
                        var g = default(Gate64);
                        if (f[5] == "true")
                        {
                            g.SetTrap((ushort)U(f[1]), U(f[2]), (long)U(f[3]), (long)U(f[4]));
                        }
                        else
                        {
                            g.SetInterrupt((ushort)U(f[1]), U(f[2]), (long)U(f[3]), (long)U(f[4]));
                        }
                        got = $"gate {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} => {g.Word(0)} {g.Word(1)} {g.Word(2)} {g.Word(3)}";
                        break;
                    }
                    case "canon":
                        got = $"canon {f[1]} => {B(R0.IsCanonical(U(f[1])))} {B(R0.IsKernelFlags(U(f[1])))}";
                        break;
                    case "init":
                        R0.PhysicalAddressBits = U(f[4]);
                        R0.Init(Fs((uint)U(f[1]), (uint)U(f[2]), (int)U(f[3])));
                        got = Globals($"init {f[1]} {f[2]} {f[3]} {f[4]} =>");
                        break;
                    case "nola57":
                        R0.DisableLA57();
                        got = Globals("nola57 =>");
                        break;
                    default:
                        cpu ??= CpuLines();
                        got = cpuAt < cpu.Count ? cpu[cpuAt++] : "<none>";
                        break;
                }
                Assert.True(line == got, $"line {n + 1}\nwant: {line}\ngot:  {got}");
            }
            Assert.Equal(cpu?.Count ?? 0, cpuAt);
        }
        finally
        {
            R0.XGetBv = oldXgetbv;
        }
    }

    [Fact]
    public void Arm64MatchesGo()
    {
        foreach (string line in Golden.Lines("ring0", "arm64.txt"))
        {
            string[] f = line.Split(' ');
            string got = f[0] switch
            {
                "addr" => $"addr {A64.Ring0.VirtualAddressBits} {A64.Ring0.PhysicalAddressBits} {A64.Ring0.UserspaceSize} {A64.Ring0.MaximumUserAddress} {A64.Ring0.KernelStartAddress}",
                "psr" => $"psr {A64.Ring0.PsrFlagsClear} {A64.Ring0.PsrModeMask} {A64.Ring0.KernelFlagsSet} {A64.Ring0.UserFlagsSet} {A64.Ring0.PSR_DAIF_MASK}",
                "vec" => $"vec {(ulong)A64.Vector.El0SyncSVC} {(ulong)A64.Vector.El0SyncDa} {(ulong)A64.Vector.El0ErrBounce} {(ulong)A64.Vector.Syscall} " +
                    $"{(ulong)A64.Vector.PageFault} {(ulong)A64.Vector.VirtualizationException} {A64.Ring0.NrInterrupts}",
                "arch" => $"arch {A64.Layout.ArchStateSize} {A64.Layout.StackSize} {A64.Layout.ErrorCode} {A64.Layout.ErrorType} {A64.Layout.FaultAddr} " +
                    $"{A64.Layout.El0Fp} {A64.Layout.Ttbr0Kvm} {A64.Layout.Ttbr0App} {A64.Layout.VecCode} {A64.Layout.AppAddr} {A64.Layout.LazyVFP} {A64.Layout.AppASID}",
                "canon" => $"canon {f[1]} => {B(A64.Ring0.IsCanonical(U(f[1])))}",
                _ => "<unknown>",
            };
            Assert.Equal(line, got);
        }
    }
}
