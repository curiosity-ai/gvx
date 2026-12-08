// Port of the copy contexts of pkg/sentry/kernel/task_usermem.go.

using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Mm;
using Gvx.Usermem;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// Copies to and from another task's address space with fixed options (Go:
/// taskCopyContext).
/// </summary>
public sealed class TaskCopyContext : ICopyContext
{
    private readonly IContext _ctx;
    private readonly Task _t;
    private readonly IOOpts _opts;

    internal TaskCopyContext(IContext ctx, Task t, IOOpts opts)
    {
        _ctx = ctx;
        _t = t;
        _opts = opts;
    }

    /// <inheritdoc/>
    public Span<byte> CopyScratchBuffer(int size) =>
        _ctx is Task ctxTask ? ctxTask.CopyScratchBuffer(size) : new byte[size];

    private Errno GetMemoryManager(out MemoryManager? tmm)
    {
        lock (_t.Mu)
        {
            tmm = _t.MemoryManager();
            if (tmm is null)
            {
                return Errno.ESRCH;
            }
            if (!tmm.IncUsers())
            {
                tmm = null;
                return Errno.EFAULT;
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n)
    {
        n = 0;
        var err = GetMemoryManager(out var tmm);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return tmm!.CopyIn(_ctx, addr, dst, _opts, out n);
        }
        finally
        {
            tmm!.DecUsers(_ctx);
        }
    }

    /// <inheritdoc/>
    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n)
    {
        n = 0;
        var err = GetMemoryManager(out var tmm);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return tmm!.CopyOut(_ctx, addr, src, _opts, out n);
        }
        finally
        {
            tmm!.DecUsers(_ctx);
        }
    }
}

public sealed partial class Task
{
    /// <summary>A copy context over this task's address space with opts (Go: CopyContext).</summary>
    public TaskCopyContext CopyContext(IContext ctx, IOOpts opts) => new(ctx, this, opts);
}
