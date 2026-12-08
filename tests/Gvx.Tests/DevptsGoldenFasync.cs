// The fasync.txt section of the devpts golden: FIOASYNC signals of
// pkg/sentry/kernel/fasync (Go devasync handler and the async operation in
// oracle/kernelgolden/devpts_golden_test.go).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Fasync;
using Gvx.Sentry.Vfs;
using FasyncPkg = Gvx.Sentry.Kernel.Fasync.Fasync;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

internal sealed partial class DevptsGoldenDriver
{
    public const ulong SysAsync = 1009;

    partial void RegisterSectionSyscalls() => F.Extra[SysAsync] = Fn(Async);

    // Go devasync.
    private static (ulong, Errno) Async(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = file.SetAsyncHandler(FasyncPkg.New(a[0].Int()), out IFileAsync? h);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            var fa = (FileAsync)h!;
            switch (a[2].Int())
            {
                case 0:
                    fa.SetOwnerTask(t, t);
                    break;
                case 1:
                    fa.SetOwnerThreadGroup(t, t.ThreadGroup());
                    break;
                case 2:
                    fa.SetOwnerProcessGroup(t, t.ThreadGroup().ProcessGroup());
                    break;
                default:
                    fa.ClearOwner();
                    break;
            }
            return (0, fa.SetSignal(new Signal(a[1].Int())));
        }
        finally
        {
            file.DecRef(t);
        }
    }

    partial void FasyncOp(string[] fs, string line, ref bool handled)
    {
        if (fs[0] != "async")
        {
            return;
        }
        F.Out.Add("> " + line);
        F.Syscall(int.Parse(fs[1], System.Globalization.CultureInfo.InvariantCulture), SysAsync,
            ulong.Parse(fs[2], System.Globalization.CultureInfo.InvariantCulture),
            ulong.Parse(fs[3], System.Globalization.CultureInfo.InvariantCulture),
            ulong.Parse(fs[4], System.Globalization.CultureInfo.InvariantCulture));
        handled = true;
    }
}
