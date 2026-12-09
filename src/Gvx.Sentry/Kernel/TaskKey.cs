// Port of pkg/sentry/kernel/task_key.go: the session keyring of a task.
// Go's Debugf messages about joined keyrings are not ported.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthKey = Gvx.Sentry.Kernel.Auth.Key;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    // The task's session keyring, if set. Protected by Mu.
    private AuthKey? _sessionKeyring;

    // Creates a session keyring and makes it the task's (Go:
    // joinNewSessionKeyringLocked). Mu must be held.
    private Errno JoinNewSessionKeyringLocked(ReadOnlySpan<byte> newKeyDesc, KeyPermissions newKeyPerms, out AuthKey? key)
    {
        var creds = Credentials();
        int maxKeys = Kernel().MaxKeySetSize.Load();
        var err = UserNamespace().Keys.Add(newKeyDesc, creds, newKeyPerms, maxKeys, out key);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _sessionKeyring = key;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Joins the session keyring named keyDesc, creating it if needed; a null
    /// keyDesc creates a new anonymous session keyring (Go: JoinSessionKeyring).
    /// </summary>
    public Errno JoinSessionKeyring(byte[]? keyDesc, out AuthKey? key)
    {
        lock (Mu)
        {
            var creds = Credentials();
            var possessed = creds.PossessedKeys(_sessionKeyring, null, null);
            AuthKey? sessionKeyring = null;
            var newKeyPerms = AuthKey.DefaultUnnamedSessionKeyringPermissions;
            ReadOnlySpan<byte> newKeyDesc = Encoding.ASCII.GetBytes(AuthKey.DefaultSessionKeyringName);
            if (keyDesc is not null)
            {
                creds.UserNamespace.Keys.ForEach(k =>
                {
                    if (k.Description.AsSpan().SequenceEqual(keyDesc) && creds.HasKeyPermission(k, possessed, KeyPermission.KeySearch))
                    {
                        sessionKeyring = k;
                        return true;
                    }
                    return false;
                });
                if (sessionKeyring is not null)
                {
                    _sessionKeyring = sessionKeyring;
                    key = sessionKeyring;
                    return Errno.NOERRNO;
                }
                newKeyDesc = keyDesc;
                newKeyPerms = AuthKey.DefaultNamedSessionKeyringPermissions;
            }
            return JoinNewSessionKeyringLocked(newKeyDesc, newKeyPerms, out key);
        }
    }

    // Go: lookupKeyLocked. Mu must be held.
    private Errno LookupKeyLocked(KeySerial keyID, out AuthKey? key)
    {
        if (keyID.Value == Linux.KEY_SPEC_SESSION_KEYRING)
        {
            if (_sessionKeyring is null)
            {
                return JoinNewSessionKeyringLocked(Encoding.ASCII.GetBytes(AuthKey.DefaultSessionKeyringName), AuthKey.DefaultUnnamedSessionKeyringPermissions, out key);
            }
            key = _sessionKeyring;
            return Errno.NOERRNO;
        }
        // The session keyring may belong to a previous user namespace.
        if (_sessionKeyring is { } k && k.ID == keyID)
        {
            key = k;
            return Errno.NOERRNO;
        }
        return UserNamespace().Keys.Lookup(keyID, out key);
    }

    /// <summary>Returns the key with keyID if the task may search it (Go: LookupKey).</summary>
    public Errno LookupKey(KeySerial keyID, out AuthKey? key)
    {
        lock (Mu)
        {
            var err = LookupKeyLocked(keyID, out key);
            if (err != Errno.NOERRNO)
            {
                key = null;
                return err;
            }
            var creds = Credentials();
            if (!creds.HasKeyPermission(key!, creds.PossessedKeys(_sessionKeyring, null, null), KeyPermission.KeySearch))
            {
                key = null;
                return Errno.EACCES;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Sets the permissions of the key with keyID (Go: SetPermsOnKey).</summary>
    public Errno SetPermsOnKey(KeySerial keyID, KeyPermissions perms)
    {
        lock (Mu)
        {
            var err = LookupKeyLocked(keyID, out var key);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var creds = Credentials();
            var possessed = creds.PossessedKeys(_sessionKeyring, null, null);
            return key!.SetPermsIfAllowed(creds, possessed, perms);
        }
    }
}
