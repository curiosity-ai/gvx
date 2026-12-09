// Port of pkg/sentry/control/cgroups.go: batched reads and writes of cgroup
// control files, in cgroup2fs when it was ever mounted and in the cgroupfs
// hierarchies otherwise.

using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Control;

/// <summary>The state of the cgroupfs control commands (Go: Cgroups).</summary>
public sealed class Cgroups
{
    public KernelT Kernel { get; set; } = null!;

    // Go: findCgroup.
    private Exception? FindCgroup(IContext ctx, CgroupControlFile file, out ICgroupImpl? cg)
    {
        cg = null;
        if (!CgroupControllerType.TryParse(file.Controller, out string ctl))
        {
            return new CgroupException("no such cgroup controller");
        }
        Exception? err = Kernel.CgroupRegistry()!.FindCgroup(ctx, ctl, file.Path, out Cgroup c);
        if (err is null)
        {
            cg = c.Impl;
        }
        return err;
    }

    private static CgroupsResult NewValue(string val) => new() { Data = val.Trim() };

    private static CgroupsResult NewError(Exception err) => new() { Data = err.Message, IsError = true };

    // A cgroup v1 or v2 node (Go: cgroup).
    private readonly struct Node(ICgroupImpl? v1, ICgroup2? v2)
    {
        public Exception? Read(IContext ctx, string name, out string value) =>
            v2 is not null ? v2.ReadControl(ctx, name, out value) : v1!.ReadControl(ctx, name, out value);

        public Exception? Write(IContext ctx, string name, string value) =>
            v2 is not null ? v2.WriteControl(ctx, name, value) : v1!.WriteControl(ctx, name, value);
    }

    // Go: resolveCgroup.
    private Exception? ResolveCgroup(IContext ctx, CgroupControlFile file, out Node node)
    {
        node = default;
        if (Kernel.Cgroup2FS().EverMounted() && Kernel.Cgroup2FS().FindCgroup(ctx, file.Path, out ICgroup2? cg2) is null)
        {
            node = new Node(null, cg2);
            return null;
        }
        Exception? err = FindCgroup(ctx, file, out ICgroupImpl? cg);
        if (err is null)
        {
            node = new Node(cg, null);
        }
        return err;
    }

    /// <summary>Reads a batch of cgroup control files (Go: ReadControlFiles).</summary>
    public void ReadControlFiles(CgroupsReadArgs args, CgroupsResults output)
    {
        IContext ctx = Kernel.SupervisorContext();
        var results = new List<CgroupsResult>(output.Results ?? []);
        foreach (CgroupsReadArg arg in args.Args ?? [])
        {
            Exception? err = ResolveCgroup(ctx, arg.File, out Node cg);
            if (err is null)
            {
                err = cg.Read(ctx, arg.File.Name, out string val);
                if (err is null)
                {
                    results.Add(NewValue(val));
                    continue;
                }
            }
            results.Add(NewError(err));
        }
        output.Results = [.. results];
    }

    /// <summary>Writes a batch of cgroup control files (Go: WriteControlFiles).</summary>
    public void WriteControlFiles(CgroupsWriteArgs args, CgroupsResults output)
    {
        IContext ctx = Kernel.SupervisorContext();
        var results = new List<CgroupsResult>(output.Results ?? []);
        foreach (CgroupsWriteArg arg in args.Args ?? [])
        {
            Exception? err = ResolveCgroup(ctx, arg.File, out Node cg);
            if (err is null)
            {
                err = cg.Write(ctx, arg.File.Name, arg.Value);
                if (err is null)
                {
                    results.Add(NewValue(""));
                    continue;
                }
            }
            results.Add(NewError(err));
        }
        output.Results = [.. results];
    }
}
