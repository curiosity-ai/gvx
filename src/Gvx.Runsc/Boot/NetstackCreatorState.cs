// The stateify code of runsc/boot.sandboxNetstackCreator
// (boot_state_autogen.go): the network stack creator of the root network
// namespace converts to the state model and back, through the Sentry's
// external model hooks.

using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Runsc.Boot;

namespace Gvx.Runsc.Boot;

internal sealed partial class SandboxNetstackCreator
{
    internal M.SandboxNetstackCreator ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SandboxNetstackCreator m))
        {
            return m;
        }
        if (_k is null)
        {
            throw new Gvx.State.StateException("a network stack creator without a kernel is not saved");
        }
        m = s.Add(this, new M.SandboxNetstackCreator());
        // Go's clock is the kernel's Timekeeper, its uid provider the kernel.
        m.clock = StateModelHooks.Iface(s, _k.Timekeeper());
        m.allowPacketEndpointWrite = _allowPacketEndpointWrite;
        m.allowLiveTCPMigration = _allowLiveTCPMigration;
        m.tcpDelayedACK = (long)_tcpDelayedACK;
        m.uid = StateModelHooks.Iface(s, _k);
        return m;
    }

    internal static SandboxNetstackCreator? Load(ModelLoader l, M.SandboxNetstackCreator? m) => l.Obj(m, m =>
    {
        var k = (Gvx.Sentry.Kernel.Kernel)StateModelHooks.Live(l, m.uid)!;
        return new SandboxNetstackCreator(m.allowPacketEndpointWrite, m.allowLiveTCPMigration, (TCPDelayedACK)m.tcpDelayedACK, k, k.UniqueID);
    }, static (_, _) => { });

    /// <summary>Installs the model hooks of runsc/boot's savable types.</summary>
    internal static void RegisterStateModel()
    {
        StateModelHooks.ExternalModel = (s, live) => live is SandboxNetstackCreator c ? c.ToModel(s) : null;
        StateModelHooks.ExternalLive = (l, m) => m is M.SandboxNetstackCreator c ? Load(l, c) : null;
    }
}
