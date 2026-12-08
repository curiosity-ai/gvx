// Port of pkg/bpf/optimizer.go.

namespace Gvx.Bpf;

public static partial class Bpf
{
    /// <summary>Largest conditional jump offset (8 bits).</summary>
    private const int MaxConditionalJumpOffset = (1 << 8) - 1;

    /// <summary>
    /// Largest unconditional jump offset the optimizer creates. K holds 32
    /// bits, but Go limits rewrites to 16 bits.
    /// </summary>
    private const int MaxUnconditionalJumpOffset = (1 << 16) - 1;

    /// <summary>
    /// Losslessly optimizes a program. The instructions must already be
    /// valid (see <see cref="Compile"/>). Returns a new array; insns is not
    /// modified, unlike Go, which may rewrite the caller's slice.
    /// </summary>
    public static Instruction[] Optimize(ReadOnlySpan<Instruction> insns)
    {
        var w = new InsnList(insns.ToArray());
        for (bool changed = true; changed;)
        {
            // Earlier passes are exhausted before later ones run, and rerun
            // whenever a later pass changes the program.
            changed = OptimizeConditionalJumps(w)
                || OptimizeSameTargetConditionalJumps(w)
                || OptimizeUnconditionalJumps(w)
                || OptimizeJumpsToReturn(w)
                || RemoveZeroInstructionJumps(w)
                || RemoveDeadCode(w)
                || RemoveRedundantLoads(w)
                || OptimizeJumpsToSmallestSetOfReturns(w);
        }
        return w.Items.AsSpan(0, w.Count).ToArray();
    }

    /// <summary>A program being optimized; removal compacts it in place.</summary>
    private sealed class InsnList(Instruction[] items)
    {
        public Instruction[] Items = items;
        public int Count = items.Length;

        public Span<Instruction> Span => Items.AsSpan(0, Count);
    }

    /// <summary>
    /// Shortens conditional jumps that land on an unconditional jump, when
    /// the final target is within the conditional offset range.
    /// </summary>
    private static bool OptimizeConditionalJumps(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool changed = false;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsConditionalJump())
            {
                continue;
            }
            Instruction t = insns[pc + ins.JumpIfTrue + 1];
            if ((t.OpCode & InstructionClassMask) == Jmp && (t.OpCode & JmpMask) == Ja)
            {
                long final = ins.JumpIfTrue + 1 + (long)t.K;
                if (final <= MaxConditionalJumpOffset)
                {
                    ins.JumpIfTrue = (byte)final;
                    changed = true;
                }
            }
            Instruction f = insns[pc + ins.JumpIfFalse + 1];
            if ((f.OpCode & InstructionClassMask) == Jmp && (f.OpCode & JmpMask) == Ja)
            {
                long final = ins.JumpIfFalse + 1 + (long)f.K;
                if (final <= MaxConditionalJumpOffset)
                {
                    ins.JumpIfFalse = (byte)final;
                    changed = true;
                }
            }
            insns[pc] = ins;
        }
        return changed;
    }

    /// <summary>Turns conditional jumps whose targets agree into unconditional jumps.</summary>
    private static bool OptimizeSameTargetConditionalJumps(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool changed = false;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsConditionalJump() || ins.JumpIfTrue != ins.JumpIfFalse)
            {
                continue;
            }
            insns[pc] = Jump(Jmp | Ja, ins.JumpIfTrue, 0, 0);
            changed = true;
        }
        return changed;
    }

    /// <summary>Collapses unconditional jumps that land on another unconditional jump.</summary>
    private static bool OptimizeUnconditionalJumps(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool changed = false;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsUnconditionalJump())
            {
                continue;
            }
            Instruction target = insns[(int)(pc + ins.K + 1)];
            if (!target.IsUnconditionalJump())
            {
                continue;
            }
            long final = (long)ins.K + 1 + target.K;
            if (final > MaxUnconditionalJumpOffset)
            {
                continue;
            }
            ins.K = (uint)final;
            insns[pc] = ins;
            changed = true;
        }
        return changed;
    }

    /// <summary>
    /// Removes the instructions marked in removed and fixes every jump so it
    /// keeps its target. A jump to a removed instruction moves to the next
    /// kept one. Returns false if nothing was marked.
    /// </summary>
    private static bool ApplyRemoval(InsnList w, bool[]? removed)
    {
        if (removed is null)
        {
            return false;
        }
        Span<Instruction> insns = w.Span;
        // newPC[pc] counts kept instructions before pc: the new index of pc,
        // or of the first kept instruction after a removed pc.
        int[] newPC = new int[insns.Length];
        int kept = 0;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            newPC[pc] = kept;
            if (!removed[pc])
            {
                kept++;
            }
        }
        // newPC[pc] <= pc, so compacting in place never overwrites an unread entry.
        int n = 0;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            if (removed[pc])
            {
                continue;
            }
            Instruction ins = insns[pc];
            if (ins.IsUnconditionalJump())
            {
                ins.K = (uint)(newPC[(int)(pc + ins.K + 1)] - newPC[pc] - 1);
            }
            else if (ins.IsConditionalJump())
            {
                ins.JumpIfTrue = (byte)(newPC[pc + ins.JumpIfTrue + 1] - newPC[pc] - 1);
                ins.JumpIfFalse = (byte)(newPC[pc + ins.JumpIfFalse + 1] - newPC[pc] - 1);
            }
            insns[n++] = ins;
        }
        w.Count = n;
        return true;
    }

    /// <summary>Removes unconditional jumps of zero instructions.</summary>
    private static bool RemoveZeroInstructionJumps(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool[]? removed = null;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            if (insns[pc].IsUnconditionalJump() && insns[pc].K == 0)
            {
                (removed ??= new bool[insns.Length])[pc] = true;
            }
        }
        return ApplyRemoval(w, removed);
    }

    /// <summary>Removes unreachable instructions.</summary>
    private static bool RemoveDeadCode(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        if (insns.IsEmpty)
        {
            return false;
        }
        bool[] reachable = new bool[insns.Length];
        var cursors = new Queue<int>();
        cursors.Enqueue(0);
        while (cursors.TryDequeue(out int cursor))
        {
            if (reachable[cursor])
            {
                continue;
            }
            reachable[cursor] = true;
            Instruction ins = insns[cursor];
            switch (ins.OpCode & InstructionClassMask)
            {
                case Ret:
                    break;
                case Jmp:
                    if (ins.IsUnconditionalJump())
                    {
                        cursors.Enqueue((int)(cursor + ins.K + 1));
                    }
                    else
                    {
                        cursors.Enqueue(cursor + ins.JumpIfTrue + 1);
                        cursors.Enqueue(cursor + ins.JumpIfFalse + 1);
                    }
                    break;
                default:
                    cursors.Enqueue(cursor + 1);
                    break;
            }
        }
        bool[]? removed = null;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            if (!reachable[pc])
            {
                (removed ??= new bool[insns.Length])[pc] = true;
            }
        }
        return ApplyRemoval(w, removed);
    }

    /// <summary>Replaces unconditional jumps to a return with a copy of that return.</summary>
    private static bool OptimizeJumpsToReturn(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool changed = false;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsUnconditionalJump())
            {
                continue;
            }
            Instruction target = insns[(int)(pc + ins.K + 1)];
            if ((target.OpCode & InstructionClassMask) != Ret)
            {
                continue;
            }
            insns[pc] = target;
            changed = true;
        }
        return changed;
    }

    /// <summary>Removes loads into A when A already holds the loaded value.</summary>
    private static bool RemoveRedundantLoads(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        // reverseWalk[pc] is the set of instructions that may flow to pc.
        // Sources of one pc are added consecutively, so checking the last
        // entry keeps each list duplicate free, as Go's set is.
        var reverseWalk = new List<int>[insns.Length];
        for (int pc = 0; pc < insns.Length; pc++)
        {
            reverseWalk[pc] = [];
        }
        static void AddSource(List<int> l, int pc)
        {
            if (l.Count == 0 || l[^1] != pc)
            {
                l.Add(pc);
            }
        }
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if (ins.IsReturn())
            {
                continue;
            }
            if (ins.IsJump())
            {
                if (ins.IsConditionalJump())
                {
                    AddSource(reverseWalk[pc + ins.JumpIfTrue + 1], pc);
                    AddSource(reverseWalk[pc + ins.JumpIfFalse + 1], pc);
                }
                else
                {
                    AddSource(reverseWalk[(int)(pc + ins.K + 1)], pc);
                }
                continue;
            }
            AddSource(reverseWalk[pc + 1], pc);
        }

        bool[]? removed = null;
        for (int pc = 0; pc < insns.Length; pc++)
        {
            Instruction ins = insns[pc];
            if ((ins.OpCode & InstructionClassMask) != Ld)
            {
                continue;
            }
            // Walk back along single-predecessor paths until an instruction
            // modifies A or may change what this load reads.
            int lastModifiedA = -1;
            List<int> before = reverseWalk[pc];
            while (before.Count == 1)
            {
                int beforePC = before[0];
                if (insns[beforePC].MayChangeLoad(ins))
                {
                    break;
                }
                if (!insns[beforePC].ModifiesRegisterA())
                {
                    before = reverseWalk[beforePC];
                    continue;
                }
                lastModifiedA = beforePC;
                break;
            }
            if (lastModifiedA != -1 && insns[pc].Equal(insns[lastModifiedA]))
            {
                (removed ??= new bool[insns.Length])[pc] = true;
            }
        }
        return ApplyRemoval(w, removed);
    }

    /// <summary>One target of a conditional jump.</summary>
    private readonly record struct JumpSource(int PC, JumpType Type);

    /// <summary>
    /// Moves every jump to the return at fromPC to the identical return at
    /// toPC, if all of them can reach it. All or nothing.
    /// </summary>
    private static bool RewriteAllJumpsToReturn(Span<Instruction> insns, int fromPC, int toPC, List<JumpSource>?[] jumpsTo)
    {
        Instruction from = insns[fromPC], to = insns[toPC];
        if (!from.IsReturn())
        {
            throw new InvalidOperationException($"attempted to rewrite jumps from {{pc={fromPC}: {from.GoValue()}}} which is not a return instruction");
        }
        if (!to.IsReturn())
        {
            throw new InvalidOperationException($"attempted to rewrite jumps to {{pc={toPC}: {to.GoValue()}}} which is not a return instruction");
        }
        if (!from.Equal(to))
        {
            throw new InvalidOperationException($"attempted to rewrite jump target to a different return instruction: from={{pc={fromPC}: {from.GoValue()}}}, to={{pc={toPC}: {to.GoValue()}}}");
        }
        if (fromPC == toPC)
        {
            return false;
        }
        List<JumpSource>? jumps = jumpsTo[fromPC];
        if (jumps is null || jumps.Count == 0)
        {
            return false;
        }
        foreach (JumpSource j in jumps)
        {
            // Jumps only go forward, so a negative offset is not possible.
            int needed = toPC - j.PC - 1;
            if (needed < 0 || needed > MaxConditionalJumpOffset)
            {
                return false;
            }
        }
        foreach (JumpSource j in jumps)
        {
            int needed = toPC - j.PC - 1;
            Instruction ins = insns[j.PC];
            switch (j.Type)
            {
                case JumpType.JumpTrue:
                    ins.JumpIfTrue = (byte)needed;
                    break;
                case JumpType.JumpFalse:
                    ins.JumpIfFalse = (byte)needed;
                    break;
                default:
                    throw new InvalidOperationException($"unexpected jump type {(long)j.Type} for jump instruction {{pc={j.PC}: {ins.GoValue()}}}");
            }
            insns[j.PC] = ins;
        }
        (jumpsTo[toPC] ??= []).AddRange(jumps);
        jumpsTo[fromPC] = null;
        return true;
    }

    /// <summary>
    /// Retargets jumps to returns onto the most popular identical return in
    /// range, so that dead code removal can drop the rest. See Go's comment
    /// in optimizer.go for the algorithm.
    /// </summary>
    private static bool OptimizeJumpsToSmallestSetOfReturns(InsnList w)
    {
        Span<Instruction> insns = w.Span;
        bool changed = false;
        int n = insns.Length;
        int[] popularity = new int[n];
        bool[] canFallThrough = new bool[n];
        // Returns of A share one key; it does not fit in 32 bits, so it
        // cannot clash with a returned constant.
        const ulong retRegisterA = 0xaaaaaaaaaaaaaaaa;
        var retValueToPC = new Dictionary<ulong, List<int>>();
        var jumpsTo = new List<JumpSource>?[n];
        for (int pc = 0; pc < n; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsJump())
            {
                continue;
            }
            if (ins.IsUnconditionalJump())
            {
                int target = (int)(pc + ins.K + 1);
                if (insns[target].IsReturn())
                {
                    throw new InvalidOperationException($"unconditional jump {{pc={pc}: {ins.GoValue()}}} to return instruction {{pc={target}: {insns[target].GoValue()}}} should have been replaced by optimizeJumpsToReturn");
                }
                continue;
            }
            int t = pc + ins.JumpIfTrue + 1;
            if (insns[t].IsReturn())
            {
                (jumpsTo[t] ??= []).Add(new JumpSource(pc, JumpType.JumpTrue));
            }
            int f = pc + ins.JumpIfFalse + 1;
            if (insns[f].IsReturn())
            {
                (jumpsTo[f] ??= []).Add(new JumpSource(pc, JumpType.JumpFalse));
            }
        }

        for (int pc = 0; pc < n; pc++)
        {
            Instruction ins = insns[pc];
            if (!ins.IsReturn())
            {
                continue;
            }
            ulong value = (ins.OpCode - Ret) switch
            {
                A => retRegisterA,
                K => ins.K,
                _ => throw new InvalidOperationException($"unknown return value in instruction at pc={pc}: {ins.GoValue()}"),
            };
            int pop = jumpsTo[pc]?.Count ?? 0;
            bool fallThrough = false;
            if (pc > 0)
            {
                int cls = insns[pc - 1].OpCode & InstructionClassMask;
                if (cls != Ret && cls != Jmp)
                {
                    pop += n;
                    fallThrough = true;
                }
            }
            if (!retValueToPC.TryGetValue(value, out List<int>? list))
            {
                retValueToPC[value] = list = [];
            }
            list.Add(pc);
            popularity[pc] = pop;
            canFallThrough[pc] = fallThrough;
        }

        // Go iterates a map here. Each return value owns disjoint
        // instructions and jump fields, so the order does not change the result.
        foreach (List<int> pcs in retValueToPC.Values)
        {
            pcs.Sort((a, b) => popularity[a] != popularity[b] ? popularity[a].CompareTo(popularity[b]) : a.CompareTo(b));
            for (int i = 0; i < pcs.Count; i++)
            {
                int unpopular = pcs[i];
                if (canFallThrough[unpopular])
                {
                    continue;
                }
                for (int j = pcs.Count - 1; j > i; j--)
                {
                    if (RewriteAllJumpsToReturn(insns, unpopular, pcs[j], jumpsTo))
                    {
                        changed = true;
                        break;
                    }
                }
            }
        }
        return changed;
    }
}
