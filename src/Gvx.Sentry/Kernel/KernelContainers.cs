// Port of the container bookkeeping of pkg/sentry/kernel/kernel.go:
// RegisterContainerName, ContainerName, RestoreContainerMapping,
// SetContainerEnv, SpecEnviron, SpecEnvironByName,
// SendExternalSignalProcessGroup, and
// the dev gofer registry (AddDevGofer, RemoveDevGofer). Also
// PIDNamespace.NumTasksPerContainer from threads.go.
//
// Gvx.Sentry cannot reference the lisafs client, so the dev gofer registry
// holds opaque handles; runsc/boot creates the clients.

using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    // Mapping: cid -> name (Go: containerNames). Guarded by _extMu.
    private readonly Dictionary<string, string> _containerNames = new(StringComparer.Ordinal);

    // Mapping: cid -> env (Go: containerEnvs). Guarded by _extMu.
    private Dictionary<string, string[]> _containerEnvs = new(StringComparer.Ordinal);

    private readonly Lock _devGofersMu = new();
    private readonly Dictionary<string, IDisposable> _devGofers = new(StringComparer.Ordinal);

    /// <summary>Registers a container name for a container ID (Go: RegisterContainerName).</summary>
    public void RegisterContainerName(string cid, string containerName)
    {
        lock (_extMu)
        {
            _containerNames[cid] = containerName;
        }
    }

    /// <summary>Returns the container name of a container ID, or "" (Go: ContainerName).</summary>
    public string ContainerName(string cid)
    {
        lock (_extMu)
        {
            return _containerNames.GetValueOrDefault(cid, "");
        }
    }

    /// <summary>
    /// Remaps old container IDs to new ones after a restore (Go:
    /// RestoreContainerMapping). containerIDs maps names to new IDs.
    /// </summary>
    public void RestoreContainerMapping(IReadOnlyDictionary<string, string> containerIDs)
    {
        lock (_extMu)
        {
            var newContainerEnvs = new Dictionary<string, string[]>(StringComparer.Ordinal);
            foreach ((string oldCID, string[] env) in _containerEnvs)
            {
                if (_containerNames.TryGetValue(oldCID, out string? name) && containerIDs.TryGetValue(name, out string? newCID))
                {
                    newContainerEnvs[newCID] = env;
                }
            }
            _containerEnvs = newContainerEnvs;

            // Delete the mapping of the old session and replace it.
            _containerNames.Clear();
            foreach (var (name, cid) in containerIDs)
            {
                _containerNames[cid] = name;
            }
        }
    }

    /// <summary>Sets the environment of a container ID (Go: SetContainerEnv).</summary>
    public void SetContainerEnv(string cid, IReadOnlyList<string> env)
    {
        lock (_extMu)
        {
            _containerEnvs[cid] = [.. env];
        }
    }

    /// <summary>The environment of a container ID, or null (Go: SpecEnviron).</summary>
    public string[]? SpecEnviron(string cid)
    {
        lock (_extMu)
        {
            return _containerEnvs.TryGetValue(cid, out string[]? env) ? [.. env] : null;
        }
    }

    /// <summary>The environment of the container with the given name, or null (Go: SpecEnvironByName).</summary>
    public string[]? SpecEnvironByName(string containerName)
    {
        lock (_extMu)
        {
            foreach ((string cid, string name) in _containerNames)
            {
                if (name == containerName)
                {
                    return _containerEnvs.TryGetValue(cid, out string[]? env) ? [.. env] : null;
                }
            }
            return null;
        }
    }

    // The container environments, for the save.
    internal Dictionary<string, string[]> ContainerEnvsForSave()
    {
        lock (_extMu)
        {
            return new Dictionary<string, string[]>(_containerEnvs, StringComparer.Ordinal);
        }
    }

    // Replaces the container environments, for the load.
    internal void SetContainerEnvsForLoad(Dictionary<string, string[]> envs)
    {
        lock (_extMu)
        {
            _containerEnvs = envs;
        }
    }

    /// <summary>
    /// Sends a forced signal to every thread group in pg and returns the first
    /// error (Go: SendExternalSignalProcessGroup).
    /// </summary>
    public Errno SendExternalSignalProcessGroup(ProcessGroup pg, in SignalInfo info)
    {
        lock (_extMu)
        {
            Errno firstErr = Errno.NOERRNO;
            foreach (ThreadGroup tg in Tasks!.Root.ThreadGroups())
            {
                if (tg.ProcessGroup() != pg)
                {
                    continue;
                }
                Errno e = tg.SendForcedSignal(info);
                if (e != Errno.NOERRNO && firstErr == Errno.NOERRNO)
                {
                    firstErr = e;
                }
            }
            return firstErr;
        }
    }

    /// <summary>Registers the dev gofer client of a container (Go: AddDevGofer).</summary>
    public void AddDevGofer(string contName, IDisposable client)
    {
        lock (_devGofersMu)
        {
            _devGofers[contName] = client;
        }
    }

    /// <summary>Closes and removes the dev gofer client of a container (Go: RemoveDevGofer).</summary>
    public void RemoveDevGofer(string contName)
    {
        IDisposable? client;
        lock (_devGofersMu)
        {
            if (!_devGofers.Remove(contName, out client))
            {
                return;
            }
        }
        client.Dispose();
    }

    /// <summary>The dev gofer client of a container, or null (Go: GetDevGoferClient).</summary>
    public IDisposable? DevGofer(string contName)
    {
        lock (_devGofersMu)
        {
            return _devGofers.GetValueOrDefault(contName);
        }
    }
}

public sealed partial class PIDNamespace
{
    /// <summary>The number of tasks in the namespace that belong to container cid (Go: NumTasksPerContainer).</summary>
    public long NumTasksPerContainer(string cid)
    {
        long tasks = 0;
        foreach (Task t in TasksList())
        {
            if (t.ContainerID() == cid)
            {
                tasks++;
            }
        }
        return tasks;
    }
}
