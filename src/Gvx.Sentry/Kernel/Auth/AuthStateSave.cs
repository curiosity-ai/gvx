// The save side of pkg/sentry/kernel/auth's stateify code
// (auth_state_autogen.go and id_map_set.go's saveRoot): live objects to the
// state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Auth;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel.Auth;

public sealed partial class UserNamespace
{
    internal M.UserNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.UserNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.UserNamespace());
        m.parent = _parent?.ToModel(s);
        m.owner = _owner.Value;
        m.Keys = Keys.ToModel(s);
        m.maxUserNamespaces = S.I32(_maxUserNamespaces.Load());
        m.numUserNamespaces = S.I32(_numUserNamespaces.Load());
        m.uidMapFromParent = IdMapModel(_uidMapFromParent);
        m.uidMapToParent = IdMapModel(_uidMapToParent);
        m.gidMapFromParent = IdMapModel(_gidMapFromParent);
        m.gidMapToParent = IdMapModel(_gidMapToParent);
        m.parentHadSetfcap = _parentHadSetfcap;
        m.setgroupsAllowed = _setgroupsAllowed;
        m.inode = s.Iface(_inode);
        return m;
    }

    private static M.IdMapSet IdMapModel(Segment.SegmentSet<uint, uint, IdMapFunctions> set)
    {
        var list = new List<M.IdMapFlatSegment>();
        for (var seg = set.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            list.Add(new M.IdMapFlatSegment { Start = seg.Start, End = seg.End, Value = seg.Value });
        }
        return new M.IdMapSet { root = list.Count == 0 ? default : list.ToArray() };
    }
}

public sealed partial class KeySet
{
    internal M.KeySet ToModel(ModelSaver s)
    {
        _mu.RLock();
        try
        {
            if (_keys is null)
            {
                return default;
            }
            var keys = new Dictionary<int, M.Key?>();
            foreach ((KeySerial id, Key k) in _keys)
            {
                keys[id.Value] = k.ToModel(s);
            }
            return new M.KeySet { keys = keys };
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}

public sealed partial class Key
{
    internal M.Key ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Key m))
        {
            return m;
        }
        return s.Add(this, new M.Key
        {
            ID = ID.Value,
            Description = new ByteString(Description),
            kuid = KUID.Value,
            kgid = KGID.Value,
            perms = Permissions().Value,
        });
    }
}

public sealed partial class Credentials
{
    internal M.Credentials ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Credentials m))
        {
            return m;
        }
        m = s.Add(this, new M.Credentials());
        m.RealKUID = RealKUID.Value;
        m.EffectiveKUID = EffectiveKUID.Value;
        m.SavedKUID = SavedKUID.Value;
        m.RealKGID = RealKGID.Value;
        m.EffectiveKGID = EffectiveKGID.Value;
        m.SavedKGID = SavedKGID.Value;
        m.FilesystemKUID = FilesystemKUID.Value;
        m.FilesystemKGID = FilesystemKGID.Value;
        m.ExtraKGIDs = ExtraKGIDs is not { Length: > 0 } ? default : Array.ConvertAll(ExtraKGIDs, g => g.Value);
        m.PermittedCaps = PermittedCaps.Value;
        m.InheritableCaps = InheritableCaps.Value;
        m.EffectiveCaps = EffectiveCaps.Value;
        m.BoundingCaps = BoundingCaps.Value;
        m.AmbientCaps = AmbientCaps.Value;
        m.KeepCaps = KeepCaps;
        m.NoSetUIDFixup = NoSetUIDFixup;
        m.UserNamespace = UserNamespace.ToModel(s);
        if (LandlockDomain is not null)
        {
            throw new StateException("Landlock domains are not saved by the port");
        }
        return m;
    }
}
