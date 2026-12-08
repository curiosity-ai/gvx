// Port of pkg/sentry/fsimpl/ebpffd/ebpffd.go: the file description of a
// loaded eBPF program.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using EbpfProgram = Gvx.Ebpf.Program;

namespace Gvx.Sentry.Fsimpl.Ebpffd;

/// <summary>An eBPF program file description (Go: ProgramFD).</summary>
public sealed class ProgramFD : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private readonly EbpfProgram _program;

    private ProgramFD(EbpfProgram program) => _program = program;

    /// <summary>Returns a file description for program on an anonymous dentry (Go: New).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, uint fileFlags, EbpfProgram program, out FileDescription? file)
    {
        file = null;
        Credentials creds = Auth.CredentialsFromContext(ctx);
        var fd = new ProgramFD(program);
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[bpf-prog]");
        try
        {
            Errno err = fd._vfsfd.Init(fd, fileFlags, creds, vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            file = fd._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    public override void Release(IContext ctx)
    {
    }

    /// <summary>The program (Go: Program).</summary>
    public EbpfProgram Program() => _program;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}
