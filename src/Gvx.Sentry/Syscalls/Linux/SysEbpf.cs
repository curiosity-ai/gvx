// Port of pkg/sentry/syscalls/linux/sys_ebpf.go: bpf(2) for cgroup device
// programs (BPF_PROG_LOAD, BPF_PROG_ATTACH, and BPF_PROG_QUERY).

using Gvx.Abi;
using Gvx.Ebpf;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using static Gvx.Abi.Linux;
using EbpfPkg = Gvx.Ebpf.Ebpf;
using KTask = Gvx.Sentry.Kernel.Task;
using ProgramFD = Gvx.Sentry.Fsimpl.Ebpffd.ProgramFD;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // Checks whether the ancestors of a cgroup allow attaching a program
    // (Linux kernel/bpf/cgroup.c:hierarchy_allows_attach()).
    private static Errno CgroupBPFAttachCheckAncestors(Cgroup2BPF?[] ancestors, CgroupAttachType attachType)
    {
        foreach (var a in ancestors)
        {
            byte flags = 0;
            int numProgs = 0;
            if (a is not null)
            {
                flags = a.Slots[attachType.Value].Flags;
                numProgs = a.Slots[attachType.Value].Progs?.Count ?? 0;
            }
            if ((flags & BPF_F_ALLOW_MULTI) == BPF_F_ALLOW_MULTI)
            {
                return Errno.NOERRNO;
            }
            if (numProgs > 0)
            {
                if ((flags & BPF_F_ALLOW_OVERRIDE) == BPF_F_ALLOW_OVERRIDE)
                {
                    return Errno.NOERRNO;
                }
                return Errno.EPERM;
            }
        }
        return Errno.NOERRNO;
    }

    // Go: bpfProgLoad.
    private static Errno BpfProgLoad(KTask t, in BPFAttrProgLoad attr, out ulong rval)
    {
        rval = 0;
        var creds = t.Credentials();
        bool hasBpf = creds.HasRootCapability(new Capability(CAP_BPF));
        bool hasSysAdmin = creds.HasRootCapability(new Capability(CAP_SYS_ADMIN));
        bool hasNetAdmin = creds.HasRootCapability(new Capability(CAP_NET_ADMIN));
        if (!hasBpf && !hasSysAdmin)
        {
            return Errno.EPERM;
        }
        var progType = new BPFProgramType(attr.ProgType);
        switch (progType.Value)
        {
            case BPF_PROG_TYPE_CGROUP_DEVICE:
                if (!hasSysAdmin && !hasNetAdmin)
                {
                    return Errno.EPERM;
                }
                break;
            default:
                return Errno.EINVAL;
        }
        if (attr.ProgFlags != 0)
        {
            return Errno.EINVAL;
        }
        if (attr.AttachBTFID != 0 || attr.AttachFD != 0)
        {
            return Errno.EINVAL;
        }
        if (attr.InstructionCount == 0 || attr.InstructionCount > BPF_COMPLEXITY_LIMIT_INSNS)
        {
            return Errno.E2BIG;
        }
        var instructions = new EBPFInstruction[attr.InstructionCount];
        var err = t.CopyInSpan(new Addr(attr.Instructions), instructions.AsSpan(), out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var prog = EbpfPkg.NewUnverifiedProgram(instructions).Validate(new BPFID(0), progType);
        err = ProgramFD.New(t, t.Kernel().VFS(), (uint)O_RDWR, prog, out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags(true), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // Go: bpfProgQuery.
    private static Errno BpfProgQuery(KTask t, ref BPFAttrProgQuery attr, Addr attrAddr, int size)
    {
        var creds = t.Credentials();
        if (!creds.HasRootCapability(new Capability(CAP_NET_ADMIN)) && !creds.HasRootCapability(new Capability(CAP_SYS_ADMIN)))
        {
            return Errno.EPERM;
        }
        if (attr.QueryFlags != 0 || attr.ProgAttachFlags != 0)
        {
            return Errno.EINVAL;
        }
        if (EbpfPkg.ParseAttachmentType(new BPFAttachType(attr.AttachType)) is not CgroupAttachType attachType)
        {
            return Errno.EINVAL;
        }
        var err = t.GetCgroup2NodeFromFD(attr.Target, out var cgroup);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint count = attr.Count;
        var accessErr = Errno.NOERRNO;
        var outProgs = new List<Cgroup2BPFProgram>();
        uint flags = 0;
        ulong revision = 0;
        uint progCount = 0;
        ulong progIDs = attr.ProgIDs;
        cgroup!.IfBPF(bpf =>
        {
            ref var slot = ref bpf.Slots[attachType.Value];
            flags = slot.Flags;
            revision = slot.Revision;
            progCount = (uint)(slot.Progs?.Count ?? 0);
            if (count > progCount)
            {
                count = progCount;
            }
            else if (count < progCount && count != 0 && progIDs != 0)
            {
                accessErr = Errno.ENOSPC;
            }
            if (slot.Progs is not null)
            {
                outProgs.AddRange(slot.Progs.GetRange(0, (int)count));
            }
        });
        attr.AttachFlags = flags;
        attr.Count = progCount;
        attr.Revision = revision + 1;
        err = t.CopyOutN(attrAddr, size, in attr, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (attr.ProgIDs != 0)
        {
            for (int i = 0; i < outProgs.Count; i++)
            {
                err = t.CopyOut(new Addr(attr.ProgIDs + (ulong)(i * 4)), outProgs[i].Prog!.ID().Value);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        return accessErr;
    }

    // Go: bpfProgAttach.
    private static Errno BpfProgAttach(KTask t, in BPFAttrProgAttach attr)
    {
        uint flags = attr.AttachFlags;
        byte slotFlags = (byte)(flags & (BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI));
        if (EbpfPkg.ParseAttachmentType(new BPFAttachType(attr.AttachType)) is not { } parsed)
        {
            return Errno.EINVAL;
        }
        if (attr.ExpectedRevision != 0 || attr.Relative != 0)
        {
            return Errno.EINVAL;
        }
        if (parsed is not CgroupAttachType attachType)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(uint)(BPF_F_ALLOW_MULTI | BPF_F_ALLOW_OVERRIDE)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & BPF_F_ALLOW_MULTI) != 0 && (flags & BPF_F_ALLOW_OVERRIDE) != 0)
        {
            return Errno.EINVAL;
        }
        var ebpfFile = t.GetFile((int)attr.AttachBPFFD);
        if (ebpfFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (ebpfFile.Impl() is not ProgramFD ebpfFD)
            {
                return Errno.EINVAL;
            }
            var prog = ebpfFD.Program();
            if (prog.ProgType() != attachType.MatchingProgType())
            {
                return Errno.EINVAL;
            }
            var err = t.GetCgroup2NodeFromFD(attr.Target, out var cgroup);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return cgroup!.WriteBPF((bpf, ancestors) =>
            {
                var aerr = CgroupBPFAttachCheckAncestors(ancestors, attachType);
                if (aerr != Errno.NOERRNO)
                {
                    return aerr;
                }
                ref var slot = ref bpf.Slots[attachType.Value];
                int n = slot.Progs?.Count ?? 0;
                if (n > 0 && slot.Flags != slotFlags)
                {
                    return Errno.EPERM;
                }
                if (n >= BPF_CGROUP_MAX_PROGS)
                {
                    return Errno.E2BIG;
                }
                if ((flags & BPF_F_ALLOW_MULTI) == 0 && n != 0)
                {
                    return Errno.EINVAL;
                }
                if (slot.Progs is not null)
                {
                    foreach (var existing in slot.Progs)
                    {
                        if (prog == existing.Prog)
                        {
                            return Errno.EINVAL;
                        }
                    }
                }
                (slot.Progs ??= []).Add(new Cgroup2BPFProgram { Prog = prog, Flags = flags });
                slot.Flags = slotFlags;
                slot.Revision++;
                return Errno.NOERRNO;
            });
        }
        finally
        {
            ebpfFile.DecRef(t);
        }
    }

    /// <summary>bpf(2).</summary>
    public static Errno Bpf(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int cmd = args[0].Int();
        Addr attrAddr = args[1].Pointer();
        uint size = args[2].Uint();
        int isize = (int)size;
        if (isize < 0 || isize > 4096)
        {
            return Errno.E2BIG;
        }
        Errno err;
        switch (cmd)
        {
            case BPF_PROG_LOAD:
                {
                    BPFAttrProgLoad attr = default;
                    err = CopyInBPFAttr(t, attrAddr, isize, ref attr);
                    return err != Errno.NOERRNO ? err : BpfProgLoad(t, attr, out rval);
                }
            case BPF_PROG_QUERY:
                {
                    BPFAttrProgQuery attr = default;
                    err = CopyInBPFAttr(t, attrAddr, isize, ref attr);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return BpfProgQuery(t, ref attr, attrAddr, Math.Min(isize, Marshaller.SizeBytes<BPFAttrProgQuery>()));
                }
            case BPF_PROG_ATTACH:
                {
                    BPFAttrProgAttach attr = default;
                    err = CopyInBPFAttr(t, attrAddr, isize, ref attr);
                    return err != Errno.NOERRNO ? err : BpfProgAttach(t, attr);
                }
            default:
                if (!t.HasRootCapability(new Capability(CAP_SYS_ADMIN)))
                {
                    return Errno.EPERM;
                }
                return Errno.EINVAL;
        }
    }

    // Copies in the attribute of a command, checking that any bytes past
    // what the port reads are zero (Go: copyInBPFAttr).
    private static Errno CopyInBPFAttr<T>(KTask t, Addr addr, int size, ref T attr) where T : unmanaged
    {
        int sizeBytes = Marshaller.SizeBytes<T>();
        int copySize = Math.Min(size, sizeBytes);
        var err = t.CopyInN(addr, copySize, ref attr, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (size > BPF_ATTR_SIZE)
        {
            var buf = new byte[size - BPF_ATTR_SIZE];
            err = t.CopyInBytes(new Addr(addr.Value + (ulong)BPF_ATTR_SIZE), buf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (byte b in buf)
            {
                if (b != 0)
                {
                    return Errno.E2BIG;
                }
            }
        }
        if (size > sizeBytes)
        {
            var buf = new byte[Math.Min(size, BPF_ATTR_SIZE) - sizeBytes];
            err = t.CopyInBytes(new Addr(addr.Value + (ulong)sizeBytes), buf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (byte b in buf)
            {
                if (b != 0)
                {
                    return Errno.EINVAL;
                }
            }
        }
        return Errno.NOERRNO;
    }
}
