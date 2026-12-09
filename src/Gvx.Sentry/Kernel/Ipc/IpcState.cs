// The stateify code of ipc.Object (pkg/sentry/kernel/ipc
// ipc_state_autogen.go).

using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Ipc;

namespace Gvx.Sentry.Kernel.Ipc;

public sealed partial class Object
{
    // A loaded object; Load fills the fields.
    private Object()
    {
        UserNS = null!;
    }

    internal M.Object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Object m))
        {
            return m;
        }
        m = s.Add(this, new M.Object());
        m.UserNS = UserNS.ToModel(s);
        m.ID = ID;
        m.Key = Key;
        m.CreatorUID = CreatorUID.Value;
        m.CreatorGID = CreatorGID.Value;
        m.OwnerUID = OwnerUID.Value;
        m.OwnerGID = OwnerGID.Value;
        m.Mode = Mode.Value;
        return m;
    }

    internal static Object Load(ModelLoader l, M.Object m) => l.Obj(m, m => new Object(), (o, m) =>
    {
        o.UserNS = UserNamespace.Load(l, m.UserNS)!;
        o.ID = m.ID;
        o.Key = m.Key;
        o.CreatorUID = new KUID(m.CreatorUID);
        o.CreatorGID = new KGID(m.CreatorGID);
        o.OwnerUID = new KUID(m.OwnerUID);
        o.OwnerGID = new KGID(m.OwnerGID);
        o.Mode = new Abi.FileMode(m.Mode);
    })!;
}
