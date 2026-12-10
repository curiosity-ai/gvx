// Port of the rpcfs part of Restore in pkg/gvx/restore.go: the restore
// configuration that reattaches ServeMounts (a caller client or the local
// client over a host path) and records every restored rpcfs mount in the
// control mount table.

using Gvx.Sentry.Fsimpl.Rpcfs;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    // Go: the rpcfs.WithRestoreConfig step of Restore.
    private IContext WithRpcfsRestoreConfig(IContext loadCtx, CheckpointManifest manifest)
    {
        var manifestRPCByTarget = new Dictionary<string, ManifestMount>(StringComparer.Ordinal);
        foreach (ManifestMount mm in manifest.Mounts ?? [])
        {
            if (mm.Type == MountKind.RPCFS)
            {
                manifestRPCByTarget[mm.GuestPath] = mm;
            }
        }
        var clients = new Dictionary<string, RestoreClient>(StringComparer.Ordinal);
        var serveByTarget = new Dictionary<string, ServeMount>(StringComparer.Ordinal);
        foreach (SandboxServeMount ssm in _serveMounts)
        {
            ServeMount sm = ssm.Mount with { SingleFile = ssm.SingleFile, Client = ssm.Client };
            clients[sm.GuestPath] = new RestoreClient
            {
                Client = sm.Client,
                Label = sm.HostPath.Length != 0 ? sm.HostPath : ssm.HostPath,
                ReadOnly = sm.ReadOnly,
                SingleFile = sm.SingleFile,
            };
            serveByTarget[sm.GuestPath] = sm;
        }
        var cfg = new RestoreConfig
        {
            Clients = clients,
            OnRestored = h =>
            {
                string target = h.Target();
                if (target.Length == 0)
                {
                    return;
                }
                bool mmReadOnly = manifestRPCByTarget.TryGetValue(target, out ManifestMount? mm) && mm.ReadOnly;
                var entry = new RpcMountEntry
                {
                    Target = target,
                    Label = h.Label(),
                    ReadOnly = h.ReadOnly() || mmReadOnly,
                    BackingReadOnly = h.BackingReadOnly(),
                    SingleFile = h.SingleFile(),
                    Detached = h.Detached(),
                    Handle = h,
                };
                if (serveByTarget.TryGetValue(target, out ServeMount? sm))
                {
                    entry.Client = sm.Client;
                    entry.ClientReadOnly = sm.ReadOnly;
                    entry.BackingReadOnly = h.BackingReadOnly() || sm.ReadOnly;
                    entry.ReadOnly = entry.ReadOnly || sm.ReadOnly;
                }
                lock (_rpcMountsMu)
                {
                    _rpcMounts[target] = entry;
                }
            },
        };
        return RestoreConfig.WithRestoreConfig(loadCtx, cfg);
    }
}
