// The load side of pkg/sentry/kernel/auth's stateify code
// (auth_state_autogen.go, id_map_set.go's loadRoot, and
// atomicptr_credentials_unsafe.go's loadPtr): the state model to live
// objects.

using Gvx.Sentry.StateModel;
using Gvx.State;
using IdMapSet = Gvx.Segment.SegmentSet<uint, uint, Gvx.Sentry.Kernel.Auth.IdMapFunctions>;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Kernel.Auth;

public sealed partial class UserNamespace
{
    private UserNamespace(ModelLoader l)
    {
    }

    internal static UserNamespace? Load(ModelLoader l, M.UserNamespace? m) => l.Obj(m, _ => new UserNamespace(l), (ns, m) => ns.Fill(l, m));

    private void Fill(ModelLoader l, M.UserNamespace m)
    {
        _parent = Load(l, m.parent);
        _owner = new KUID(m.owner);
        Keys.FromModel(l, m.Keys);
        _maxUserNamespaces.Store(m.maxUserNamespaces.value);
        _numUserNamespaces.Store(m.numUserNamespaces.value);
        ImportIdMap(_uidMapFromParent, m.uidMapFromParent);
        ImportIdMap(_uidMapToParent, m.uidMapToParent);
        ImportIdMap(_gidMapFromParent, m.gidMapFromParent);
        ImportIdMap(_gidMapToParent, m.gidMapToParent);
        _parentHadSetfcap = m.parentHadSetfcap;
        _setgroupsAllowed = m.setgroupsAllowed;
        _inode = (Refs.ITryRefCounter?)ModelLoad.Iface(l, m.inode);
    }

    // Go: idMapSet.loadRoot.
    private static void ImportIdMap(IdMapSet set, M.IdMapSet m)
    {
        var fs = new IdMapSet.FlatSegment[m.root.Length];
        for (int i = 0; i < fs.Length; i++)
        {
            M.IdMapFlatSegment f = m.root.Span[i];
            fs[i] = new IdMapSet.FlatSegment(f.Start, f.End, f.Value);
        }
        set.ImportSlice(fs);
    }
}

public sealed partial class KeySet
{
    internal void FromModel(ModelLoader l, M.KeySet m)
    {
        if (m.keys is null)
        {
            _keys = null;
            return;
        }
        _keys = [];
        foreach ((int id, M.Key? k) in m.keys)
        {
            _keys[new KeySerial(id)] = Key.Load(l, k)!;
        }
    }
}

public sealed partial class Key
{
    internal static Key? Load(ModelLoader l, M.Key? m) => l.Obj(m, m =>
        new Key(new KeySerial(m.ID), m.Description.Span.ToArray(), new KUID(m.kuid), new KGID(m.kgid), new KeyPermissions(m.perms)),
        static (_, _) => { });
}

public sealed partial class Credentials
{
    internal static Credentials? Load(ModelLoader l, M.Credentials? m) => l.Obj(m, _ => new Credentials(), (c, m) =>
    {
        c.RealKUID = new KUID(m.RealKUID);
        c.EffectiveKUID = new KUID(m.EffectiveKUID);
        c.SavedKUID = new KUID(m.SavedKUID);
        c.RealKGID = new KGID(m.RealKGID);
        c.EffectiveKGID = new KGID(m.EffectiveKGID);
        c.SavedKGID = new KGID(m.SavedKGID);
        c.FilesystemKUID = new KUID(m.FilesystemKUID);
        c.FilesystemKGID = new KGID(m.FilesystemKGID);
        c.ExtraKGIDs = m.ExtraKGIDs.Array is null ? [] : Array.ConvertAll(m.ExtraKGIDs.Span.ToArray(), g => new KGID(g));
        c.PermittedCaps = new CapabilitySet(m.PermittedCaps);
        c.InheritableCaps = new CapabilitySet(m.InheritableCaps);
        c.EffectiveCaps = new CapabilitySet(m.EffectiveCaps);
        c.BoundingCaps = new CapabilitySet(m.BoundingCaps);
        c.AmbientCaps = new CapabilitySet(m.AmbientCaps);
        c.KeepCaps = m.KeepCaps;
        c.NoSetUIDFixup = m.NoSetUIDFixup;
        c.UserNamespace = UserNamespace.Load(l, m.UserNamespace)!;
        if (m.LandlockDomain is not null)
        {
            throw new StateException("Landlock domains are not restored by the port");
        }
    });
}
