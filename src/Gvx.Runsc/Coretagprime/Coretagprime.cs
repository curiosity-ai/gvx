// Port of runsc/coretagprime/coretagprime.go. Linux only.
//
// Go runs this from a package init function. .NET has no package init, so the
// entry point calls Prime(args) before it starts other threads.

using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Runsc.Coretagprime;

/// <summary>Creates a core-scheduling cookie early for `runsc create --enable-core-tags`.</summary>
public static class Coretagprime
{
    private const ulong PR_SCHED_CORE = 62, PR_SCHED_CORE_CREATE = 1, PR_SCHED_CORE_SCOPE_THREAD = 0;

    /// <summary>
    /// If args (without the program name) ask for `create` with core tags, starts
    /// a thread that creates a core cookie for itself and then parks for
    /// the life of the process, as Go's locked goroutine does.
    /// </summary>
    public static void Prime(IReadOnlyList<string> args)
    {
        if (!IsCoreTagsCreate(args) || !OperatingSystem.IsLinux())
        {
            return;
        }
        var t = new Thread(() =>
        {
            if (Posix.Syscall6(Sysno.Prctl, PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0, PR_SCHED_CORE_SCOPE_THREAD, 0, 0) < 0)
            {
                return;
            }
            Thread.Sleep(Timeout.Infinite);
        })
        { IsBackground = true, Name = "coretagprime" };
        t.Start();
    }

    /// <summary>
    /// Reports whether args contain the `create` subcommand and the core tagging
    /// flag in the form that config.ToFlags emits or a bare boolean flag.
    /// </summary>
    public static bool IsCoreTagsCreate(IReadOnlyList<string> args)
    {
        bool create = false, coreTags = false;
        foreach (string arg in args)
        {
            switch (arg)
            {
                case "create":
                    create = true;
                    break;
                case "--enable-core-tags" or "--enable-core-tags=true" or "-enable-core-tags" or "-enable-core-tags=true":
                    coreTags = true;
                    break;
            }
        }
        return create && coreTags;
    }
}
