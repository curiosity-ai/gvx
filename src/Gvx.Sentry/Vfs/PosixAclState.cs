// The stateify code of pkg/sentry/vfs's PosixACL (vfs_state_autogen.go).
// Go builds the entry slices with append from make(T, 0), and copies of an
// ACL share them, so the saved arrays carry Go's append capacity and are
// shared by identity.

using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Vfs;

namespace Gvx.Sentry.Vfs;

/// <summary>The model conversions of POSIX ACLs.</summary>
internal static class PosixACLModels
{
    // The size of Go's ACLUser and ACLGroup: a uint32 ID and a uint16 mask,
    // padded to 8 bytes.
    private const long EntrySize = 8;

    internal static M.PosixACL? ToModel(this PosixACL? acl, ModelSaver s)
    {
        if (acl is null)
        {
            return null;
        }
        if (s.TryGet(acl, out M.PosixACL m))
        {
            return m;
        }
        m = s.Add(acl, new M.PosixACL());
        m.UGOPerms = acl.UGOPerms;
        m.Mask = acl.Mask is { } mask ? new GoBox<ushort> { Value = (ushort)mask } : null;
        if (!s.TryGet(acl.Users, out M.ACLUser[] users))
        {
            users = s.Add(acl.Users, new M.ACLUser[AppendCap(acl.Users.Length)]);
            for (int i = 0; i < acl.Users.Length; i++)
            {
                users[i] = new M.ACLUser { UID = acl.Users[i].UID.Value, Perms = (ushort)acl.Users[i].Perms };
            }
        }
        m.Users = new GoSlice<M.ACLUser>(users, acl.Users.Length);
        if (!s.TryGet(acl.Groups, out M.ACLGroup[] groups))
        {
            groups = s.Add(acl.Groups, new M.ACLGroup[AppendCap(acl.Groups.Length)]);
            for (int i = 0; i < acl.Groups.Length; i++)
            {
                groups[i] = new M.ACLGroup { GID = acl.Groups[i].GID.Value, Perms = (ushort)acl.Groups[i].Perms };
            }
        }
        m.Groups = new GoSlice<M.ACLGroup>(groups, acl.Groups.Length);
        return m;
    }

    // The capacity of a slice that n appends grew from make([]T, 0).
    private static long AppendCap(int n)
    {
        long cap = 0;
        for (int len = 1; len <= n; len++)
        {
            if (len > cap)
            {
                cap = GoSliceGrowth.Cap(cap, len, EntrySize, true);
            }
        }
        return cap;
    }

    internal static PosixACL? Load(ModelLoader l, M.PosixACL? m) => l.Obj(m, m =>
    {
        var acl = new PosixACL { UGOPerms = m.UGOPerms };
        if (m.Mask is { } mask)
        {
            acl.Mask = (AccessTypes)mask.Value;
        }
        int nu = m.Users.Length;
        acl.Users = m.Users.Array is { } ua
            ? l.Obj(ua, a => Array.ConvertAll(a.AsSpan(0, nu).ToArray(), u => new ACLUser(new KUID(u.UID), (AccessTypes)u.Perms)), static (_, _) => { })!
            : [];
        int ng = m.Groups.Length;
        acl.Groups = m.Groups.Array is { } ga
            ? l.Obj(ga, a => Array.ConvertAll(a.AsSpan(0, ng).ToArray(), g => new ACLGroup(new KGID(g.GID), (AccessTypes)g.Perms)), static (_, _) => { })!
            : [];
        return acl;
    }, static (_, _) => { });
}
