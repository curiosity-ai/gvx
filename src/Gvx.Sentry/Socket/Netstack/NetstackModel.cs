// The state model of Go's netstack.restoredStackCreator
// (pkg/sentry/socket/netstack/namespace_restore_xplat.go). Go registers it
// by hand with an atomic counter field, so stateify-cs does not derive it.

using Gvx.State;

namespace Gvx.Sentry.StateModel.Sentry.Socket.Netstack;

/// <summary>The saved fields of Go pkg/sentry/socket/netstack.restoredStackCreator.</summary>
[Savable("pkg/sentry/socket/netstack.restoredStackCreator")]
public sealed partial class RestoredStackCreator
{
    public Stack? root;
    public ulong nextID;
}
