// Port of StartInNS, startInNS, and SetUIDGIDMappings of
// runsc/specutils/namespace.go: start a command in new or existing
// namespaces.

using Gvx.Interop;
using Gvx.Runsc.Donation;
using Gvx.Specs;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    /// <summary>
    /// Joins or creates the namespaces nss and starts cmd, then restores this
    /// thread's namespaces. Runs on a dedicated thread, since joining a
    /// namespace changes only the calling thread. If a namespace cannot be
    /// restored, that thread blocks forever, as in Go: its child may hold a
    /// parent death signal tied to it. For the same reason the thread lives
    /// until a child with a parent death signal exits.
    /// </summary>
    public static void StartInNS(ExecCmd cmd, IReadOnlyList<LinuxNamespace> nss)
    {
        Exception? err = null;
        using var started = new ManualResetEventSlim(false);
        var t = new Thread(() =>
        {
            // The child may hold a parent death signal tied to this thread,
            // so the thread lives until the child exits (Go keeps the locked
            // thread in its pool).
            PdeathsigThread.MarkKeeper();
            List<Func<Exception?>> restores = [];
            try
            {
                restores = StartInNSLocked(cmd, nss, out err);
            }
            finally
            {
                started.Set();
            }
            foreach (Func<Exception?> restore in restores)
            {
                if (restore() is { } rerr)
                {
                    Log.Debugf($"Block the current system thread due to: {rerr.Message}");
                    Thread.Sleep(Timeout.Infinite);
                }
            }
            if (err is null && cmd.Pid > 0 && (cmd.SysProcAttr?.Pdeathsig ?? 0) != 0)
            {
                PdeathsigThread.HoldUntilExit(cmd.Pid);
            }
        })
        {
            IsBackground = true,
            Name = "runsc-startinns",
        };
        t.Start();
        started.Wait();
        if (err is not null)
        {
            throw err;
        }
    }

    private static List<Func<Exception?>> StartInNSLocked(ExecCmd cmd, IReadOnlyList<LinuxNamespace> nss, out Exception? err)
    {
        cmd.SysProcAttr ??= new SysProcAttr();
        var restores = new List<Func<Exception?>>();
        err = null;
        try
        {
            foreach (LinuxNamespace ns in nss)
            {
                if (ns.Path.Length == 0)
                {
                    // No path: create a new namespace.
                    cmd.SysProcAttr.Cloneflags |= NsCloneFlag(ns.Type);
                    continue;
                }
                // Join the namespace, and restore this one afterwards.
                restores.Add(ApplyNS(ns));
            }
            cmd.Start();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            err = e;
        }
        return restores;
    }

    /// <summary>Copies the spec's user and group id mappings to cmd.</summary>
    public static void SetUIDGIDMappings(ExecCmd cmd, Spec s)
    {
        if (s.Linux is null)
        {
            return;
        }
        cmd.SysProcAttr ??= new SysProcAttr();
        foreach (LinuxIDMapping idMap in s.Linux.UIDMappings ?? [])
        {
            Log.Infof($"Mapping host uid {idMap.HostID} to container uid {idMap.ContainerID} (size={idMap.Size})");
            (cmd.SysProcAttr.UidMappings ??= []).Add(new IdMap(idMap.ContainerID, idMap.HostID, idMap.Size));
        }
        foreach (LinuxIDMapping idMap in s.Linux.GIDMappings ?? [])
        {
            Log.Infof($"Mapping host gid {idMap.HostID} to container gid {idMap.ContainerID} (size={idMap.Size})");
            (cmd.SysProcAttr.GidMappings ??= []).Add(new IdMap(idMap.ContainerID, idMap.HostID, idMap.Size));
        }
    }
}
