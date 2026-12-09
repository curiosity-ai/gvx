// Port of pkg/sentry/syscalls/linux/sys_landlock.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // The Landlock ABI version: filesystem access rights of ABI 1.
    private const ulong LandlockABIVersion = 1;

    // The errata bitmask: bit N-1 stands for erratum N. Only erratum 3, the
    // handling of disconnected directories, applies.
    private const ulong LandlockErrata = 1 << (3 - 1);

    // The size of struct landlock_ruleset_attr in ABI 1.
    private const ulong LandlockRulesetAttrMinSize = 8;

    // The accesses that make sense on a file that is not a directory.
    private const ulong LandlockFileAccessFS = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;

    /// <summary>landlock_create_ruleset(2).</summary>
    public static Errno LandlockCreateRuleset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.Kernel().LandlockEnabled)
        {
            return Errno.ENOSYS;
        }
        Addr addr = args[0].Pointer();
        ulong size = args[1].SizeT();
        uint flags = args[2].Uint();
        if (flags != 0)
        {
            if (addr.Value != 0 || size != 0)
            {
                return Errno.EINVAL;
            }
            switch (flags)
            {
                case LANDLOCK_CREATE_RULESET_VERSION:
                    rval = LandlockABIVersion;
                    return Errno.NOERRNO;
                case LANDLOCK_CREATE_RULESET_ERRATA:
                    rval = LandlockErrata;
                    return Errno.NOERRNO;
                default:
                    return Errno.EINVAL;
            }
        }
        if (addr.Value == 0)
        {
            return Errno.EFAULT;
        }
        if (size < LandlockRulesetAttrMinSize)
        {
            return Errno.EINVAL;
        }
        if (size > 4096)
        {
            return Errno.E2BIG;
        }
        Errno err;
        if (size > LandlockRulesetAttrMinSize)
        {
            // A larger struct from a newer ABI is accepted if its unknown
            // fields are zero.
            Addr tailAddr = addr.AddLength(LandlockRulesetAttrMinSize, out bool ok);
            if (!ok)
            {
                return Errno.EFAULT;
            }
            var tail = new byte[size - LandlockRulesetAttrMinSize];
            err = t.CopyInBytes(tailAddr, tail, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (byte b in tail)
            {
                if (b != 0)
                {
                    return Errno.E2BIG;
                }
            }
        }
        err = t.CopyIn(addr, out ulong handledAccessFS);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((handledAccessFS & ~(ulong)LANDLOCK_ACCESS_FS_V1) != 0)
        {
            return Errno.EINVAL;
        }
        if (handledAccessFS == 0)
        {
            return Errno.ENOMSG;
        }
        var vfsObj = t.Kernel().VFS();
        var ruleset = vfsObj.NewLandlockRuleset(handledAccessFS);
        err = vfsObj.NewLandlockRulesetFD(t, t.Credentials(), ruleset, out var file);
        if (err != Errno.NOERRNO)
        {
            ruleset.Release(t);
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

    /// <summary>landlock_add_rule(2).</summary>
    public static Errno LandlockAddRule(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.Kernel().LandlockEnabled)
        {
            return Errno.ENOSYS;
        }
        int rulesetFD = args[0].Int();
        int ruleType = args[1].Int();
        Addr addr = args[2].Pointer();
        uint flags = args[3].Uint();
        if (flags != 0)
        {
            return Errno.EINVAL;
        }
        var rulesetFile = t.GetFile(rulesetFD);
        if (rulesetFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = LandlockRulesetFD.FromFD(rulesetFile, AccessTypes.MayWrite, out var ruleset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ruleType != LANDLOCK_RULE_PATH_BENEATH)
            {
                return Errno.EINVAL;
            }
            if (addr.Value == 0)
            {
                return Errno.EFAULT;
            }
            err = t.CopyIn(addr, out LandlockPathBeneathAttr attr);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (attr.AllowedAccess == 0)
            {
                return Errno.ENOMSG;
            }
            if ((attr.AllowedAccess & ~ruleset!.HandledAccessFS()) != 0)
            {
                return Errno.EINVAL;
            }
            var parent = t.GetFile(attr.ParentFD);
            if (parent is null)
            {
                return Errno.EBADF;
            }
            try
            {
                if (!parent.Mount().LandlockNameable())
                {
                    return Errno.EBADFD;
                }
                err = parent.Stat(t, new StatOptions { Mask = STATX_TYPE }, out var stat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if ((stat.Mode & S_IFMT) != S_IFDIR && (attr.AllowedAccess & ~LandlockFileAccessFS) != 0)
                {
                    return Errno.EINVAL;
                }
                err = parent.Mount().Filesystem().LandlockObject(parent.Dentry(), out var obj);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                ruleset.AddRule(t, obj!, attr.AllowedAccess);
                return Errno.NOERRNO;
            }
            finally
            {
                parent.DecRef(t);
            }
        }
        finally
        {
            rulesetFile.DecRef(t);
        }
    }

    /// <summary>landlock_restrict_self(2).</summary>
    public static Errno LandlockRestrictSelf(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.Kernel().LandlockEnabled)
        {
            return Errno.ENOSYS;
        }
        int rulesetFD = args[0].Int();
        uint flags = args[1].Uint();
        if (flags != 0)
        {
            return Errno.EINVAL;
        }
        if (!t.GetNoNewPrivs() && !t.HasSelfCapability(new Capability(CAP_SYS_ADMIN)))
        {
            return Errno.EPERM;
        }
        var rulesetFile = t.GetFile(rulesetFD);
        if (rulesetFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = LandlockRulesetFD.FromFD(rulesetFile, AccessTypes.MayRead, out var ruleset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = LandlockDomain.Stack(t.LandlockDomain(), ruleset!, out var dom);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            t.SetLandlockDomain(dom!);
            return Errno.NOERRNO;
        }
        finally
        {
            rulesetFile.DecRef(t);
        }
    }
}
