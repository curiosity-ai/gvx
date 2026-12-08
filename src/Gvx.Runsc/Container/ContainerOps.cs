// Port of the runsc/container/container.go operations on running
// containers that runsc/cmd uses: WaitCheckpoint, WaitRestore,
// WaitFSCheckpoint, WaitFSRestore, Processes, and Event with populateStats.

using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cgroup;
using Gvx.Sentry.Control.Controlapi;
using CgroupPkg = Gvx.Runsc.Cgroup.Cgroup;

namespace Gvx.Runsc.Container;

public sealed partial class Container
{
    /// <summary>Waits for the next checkpoint of the sandbox to complete.</summary>
    public void WaitCheckpoint()
    {
        Log.Debugf($"Waiting for checkpoint to complete in container, cid: {ID}");
        CheckSandboxRunning();
        Sandbox!.WaitCheckpoint();
    }

    /// <summary>Waits for the restore of the sandbox to complete.</summary>
    public void WaitRestore()
    {
        Log.Debugf($"Waiting for restore to complete in container, cid: {ID}");
        CheckSandboxRunning();
        Sandbox!.WaitRestore();
    }

    /// <summary>Waits for the next filesystem checkpoint of the sandbox to complete.</summary>
    public void WaitFSCheckpoint()
    {
        Log.Debugf($"Waiting for filesystem checkpoint to complete in container, cid: {ID}");
        CheckSandboxRunning();
        Sandbox!.WaitFSCheckpoint();
    }

    /// <summary>Waits for the filesystem restore of the container to complete.</summary>
    public void WaitFSRestore()
    {
        Log.Debugf($"Waiting for filesystem restore to complete in container, cid: {ID}");
        CheckSandboxRunning();
        Sandbox!.WaitFSRestore(ID);
    }

    /// <summary>The processes of the container.</summary>
    public Process[]? Processes()
    {
        if (RequireStatus("get processes of", Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Paused) is { } e)
        {
            throw e;
        }
        return Sandbox!.Processes(ID);
    }

    /// <summary>The event and usage data of the container, with CPU usage scaled by the host cgroup.</summary>
    public EventOut Event()
    {
        Log.Debugf($"Getting events for container, cid: {ID}");
        if (RequireStatus("get events for", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Paused) is { } e)
        {
            throw e;
        }
        EventOut ev = Sandbox!.Event(ID);
        PopulateStats(ev);
        return ev;
    }

    // Splits the cgroup CPU usage between the containers in proportion to the
    // sentry's own accounting (Go: populateStats).
    private void PopulateStats(EventOut ev)
    {
        ulong numContainers = (ulong)(ev.ContainerUsage?.Count ?? 0);
        if (numContainers == 0)
        {
            Log.Warningf($"events: no containers listed in usage, returning zero CPU usage");
            ev.Event.Data.CPU.Usage.Total = 0;
            return;
        }
        ulong containerUsage = 0;
        ulong allContainersUsage = 0;
        foreach ((string id, ulong usage) in ev.ContainerUsage!)
        {
            allContainersUsage += usage;
            if (id == ID)
            {
                containerUsage = usage;
            }
        }
        ICgroup cg;
        try
        {
            cg = CgroupPkg.NewFromPid(Sandbox!.Pid.Load(), false);
        }
        catch (Exception ex) when (ex is RunscException or IOException)
        {
            Log.Warningf($"events: no cgroups");
            ev.Event.Data.CPU.Usage.Total = containerUsage;
            return;
        }
        ulong cgroupsUsage = 0;
        Exception? err = null;
        try
        {
            cgroupsUsage = cg.CPUUsage();
        }
        catch (Exception ex) when (ex is RunscException or IOException)
        {
            err = ex;
        }
        if (err is not null || cgroupsUsage == 0)
        {
            Log.Warningf($"events: failed when getting cgroup CPU usage for container: usage={cgroupsUsage}, err: {err?.Message ?? "<nil>"}");
            ev.Event.Data.CPU.Usage.Total = containerUsage;
            return;
        }
        if (allContainersUsage == 0)
        {
            Log.Warningf($"events: no sentry CPU usage reported");
            allContainersUsage = cgroupsUsage;
            containerUsage = cgroupsUsage / numContainers;
        }
        double total = containerUsage * ((double)cgroupsUsage / allContainersUsage);
        ev.Event.Data.CPU.Usage.Total = (ulong)total;
    }
}
