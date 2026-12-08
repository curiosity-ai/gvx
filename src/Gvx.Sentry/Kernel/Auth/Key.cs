// Port of pkg/sentry/kernel/auth/key.go.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Sync;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;

namespace Gvx.Sentry.Kernel.Auth;

/// <summary>A key's ID (Go: auth.KeySerial).</summary>
public readonly record struct KeySerial(int Value)
{
    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A permission that can be checked on a key (Go: auth.KeyPermission).</summary>
public enum KeyPermission : long
{
    KeyView,
    KeyRead,
    KeyWrite,
    KeySearch,
    KeyLink,
    KeySetAttr,
}

/// <summary>A key's permission mask: possessor, owner, group, and other bytes (Go: auth.KeyPermissions).</summary>
public readonly record struct KeyPermissions(ulong Value)
{
    /// <summary>Formats the mask as "%08x[possessor=...,owner=...,group=...,other=...]".</summary>
    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append(Value.ToString("x8", System.Globalization.CultureInfo.InvariantCulture)).Append('[');
        ReadOnlySpan<int> shifts = [Key.PossessorShift, Key.OwnerShift, Key.GroupShift, Key.OtherShift];
        string[] kinds = ["possessor", "owner", "group", "other"];
        for (int i = 0; i < 4; i++)
        {
            if (i != 0)
            {
                sb.Append(',');
            }
            sb.Append(kinds[i]).Append('=');
            ulong kindPerms = Value >> shifts[i];
            ReadOnlySpan<char> letters = "vrwsla";
            for (int b = 0; b < 6; b++)
            {
                sb.Append((kindPerms & (1UL << b)) != 0 ? letters[b] : '-');
            }
        }
        return sb.Append(']').ToString();
    }
}

/// <summary>A keyring key (Go: auth.Key). Only keyrings exist so far.</summary>
public sealed class Key
{
    public const int MaxKeyDescSize = 4096;
    public const int MaxSetSize = 200;

    internal const ulong PossessorMask = 0x3f000000;
    internal const int PossessorShift = 24;
    internal const ulong OwnerMask = 0x003f0000;
    internal const int OwnerShift = 16;
    internal const ulong GroupMask = 0x00003f00;
    internal const int GroupShift = 8;
    internal const ulong OtherMask = 0x0000003f;
    internal const int OtherShift = 0;

    internal const ulong PermView = 0x01;
    internal const ulong PermRead = 0x02;
    internal const ulong PermWrite = 0x04;
    internal const ulong PermSearch = 0x08;
    internal const ulong PermLink = 0x10;
    internal const ulong PermSetAttr = 0x20;
    internal const ulong PermAll = PermView | PermRead | PermWrite | PermSearch | PermLink | PermSetAttr;

    /// <summary>The name of the default session keyring.</summary>
    public const string DefaultSessionKeyringName = "_ses";

    /// <summary>Permissions of an unnamed session keyring.</summary>
    public static readonly KeyPermissions DefaultUnnamedSessionKeyringPermissions =
        new((PermAll << PossessorShift) | ((PermView | PermRead) << OwnerShift));

    /// <summary>Permissions of a named session keyring.</summary>
    public static readonly KeyPermissions DefaultNamedSessionKeyringPermissions =
        new((PermAll << PossessorShift) | ((PermView | PermRead | PermLink) << OwnerShift));

    /// <summary>The type name of every key so far.</summary>
    public const string KeyTypeKeyring = "keyring";

    private AtomicUint64 _perms;

    internal Key(KeySerial id, byte[] description, KUID kuid, KGID kgid, KeyPermissions perms)
    {
        ID = id;
        Description = description;
        KUID = kuid;
        KGID = kgid;
        _perms.Store(perms.Value);
    }

    public KeySerial ID { get; }

    /// <summary>The key's description, as bytes.</summary>
    public byte[] Description { get; }

    public KUID KUID { get; }

    public KGID KGID { get; }

    public string Type() => KeyTypeKeyring;

    public KeyPermissions Permissions() => new(_perms.Load());

    /// <summary>Sets the permissions if creds hold KeySetAttr on the key.</summary>
    public Errno SetPermsIfAllowed(Credentials creds, PossessedKeys possessed, KeyPermissions newPerms)
    {
        if (!creds.HasKeyPermission(this, possessed, KeyPermission.KeySetAttr))
        {
            return Errno.EACCES;
        }
        _perms.Store(newPerms.Value);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Formats the key as Go's id=%d,perms=0x%x,desc=%q. KeyPermissions is a
    /// Stringer, so Go's %x hex-encodes its String text rather than the number.
    /// </summary>
    public override string ToString() =>
        $"id={ID.Value},perms=0x{Convert.ToHexStringLower(Encoding.ASCII.GetBytes(Permissions().ToString()))},desc={GoQuote(Description)}";

    private static string GoQuote(byte[] s)
    {
        var sb = new StringBuilder("\"");
        foreach (byte b in s)
        {
            switch (b)
            {
                case (byte)'"': sb.Append("\\\""); break;
                case (byte)'\\': sb.Append("\\\\"); break;
                case (byte)'\n': sb.Append("\\n"); break;
                case (byte)'\t': sb.Append("\\t"); break;
                case (byte)'\r': sb.Append("\\r"); break;
                default:
                    if (b is >= 0x20 and < 0x7f)
                    {
                        sb.Append((char)b);
                    }
                    else
                    {
                        sb.Append("\\x").Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
                    }
                    break;
            }
        }
        return sb.Append('"').ToString();
    }
}

/// <summary>The keys a task possesses (Go: auth.PossessedKeys).</summary>
public sealed class PossessedKeys
{
    internal readonly HashSet<KeySerial> Possessed = [];
}

/// <summary>A set of keys (Go: auth.KeySet).</summary>
public sealed class KeySet
{
    private RWMutex _mu;
    private Dictionary<KeySerial, Key>? _keys;

    /// <summary>Returns the key with keyID, or ENOKEY.</summary>
    public Errno Lookup(KeySerial keyID, out Key? key)
    {
        _mu.RLock();
        try
        {
            key = null;
            return _keys is not null && _keys.TryGetValue(keyID, out key) ? Errno.NOERRNO : Errno.ENOKEY;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Calls fn for each key until it returns true. The order is insertion order, not Go's random map order.</summary>
    public void ForEach(Func<Key, bool> fn)
    {
        _mu.RLock();
        try
        {
            if (_keys is null)
            {
                return;
            }
            foreach (Key k in _keys.Values)
            {
                if (fn(k))
                {
                    return;
                }
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    // A random nonzero ID; -MinValue stays negative, as in Go.
    private static KeySerial GetNewID()
    {
        Span<byte> b = stackalloc byte[4];
        int newID = 0;
        while (newID == 0)
        {
            RandomNumberGenerator.Fill(b);
            newID = BinaryPrimitives.ReadInt32LittleEndian(b);
        }
        if (newID < 0)
        {
            newID = unchecked(-newID);
        }
        return new KeySerial(newID);
    }

    /// <summary>Adds a key owned by creds' effective IDs.</summary>
    public Errno Add(ReadOnlySpan<byte> description, Credentials creds, KeyPermissions perms, long keySizeLimit, out Key? key)
    {
        key = null;
        if (description.Length >= Key.MaxKeyDescSize)
        {
            return Errno.EINVAL;
        }
        _mu.Lock();
        try
        {
            if ((_keys?.Count ?? 0) >= keySizeLimit)
            {
                return Errno.EDQUOT;
            }
            _keys ??= [];
            KeySerial newID = GetNewID();
            while (_keys.ContainsKey(newID))
            {
                newID = GetNewID();
            }
            key = new Key(newID, description.ToArray(), creds.EffectiveKUID, creds.EffectiveKGID, perms);
            _keys[newID] = key;
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }
}

public sealed partial class Credentials
{
    /// <summary>Returns the keys among the given keyrings that grant the possessor search permission.</summary>
    public PossessedKeys PossessedKeys(Key? sessionKeyring, Key? processKeyring, Key? threadKeyring)
    {
        var possessed = new PossessedKeys();
        foreach (Key? k in (ReadOnlySpan<Key?>)[sessionKeyring, processKeyring, threadKeyring])
        {
            if (k is null)
            {
                continue;
            }
            if ((((k.Permissions().Value & Key.PossessorMask) >> Key.PossessorShift) & Key.PermSearch) != 0)
            {
                possessed.Possessed.Add(k.ID);
            }
        }
        return possessed;
    }

    /// <summary>Reports whether the credentials hold permission on k (security/keys/permission.c:key_task_permission).</summary>
    public bool HasKeyPermission(Key k, PossessedKeys possessed, KeyPermission permission)
    {
        ulong keyPerms = k.Permissions().Value;
        ulong perms;
        if (FilesystemKUID == k.KUID)
        {
            perms = (keyPerms & Key.OwnerMask) >> Key.OwnerShift;
        }
        else if (k.KGID.Ok() && (keyPerms & Key.GroupMask) != 0 && InGroup(k.KGID))
        {
            perms = (keyPerms & Key.GroupMask) >> Key.GroupShift;
        }
        else
        {
            perms = keyPerms & Key.OtherMask;
        }
        if (possessed.Possessed.Contains(k.ID))
        {
            perms |= (keyPerms & Key.PossessorMask) >> Key.PossessorShift;
        }
        return permission switch
        {
            KeyPermission.KeyView => (perms & Key.PermView) != 0,
            KeyPermission.KeyRead => (perms & Key.PermRead) != 0,
            KeyPermission.KeyWrite => (perms & Key.PermWrite) != 0,
            KeyPermission.KeySearch => (perms & Key.PermSearch) != 0,
            KeyPermission.KeyLink => (perms & Key.PermLink) != 0,
            KeyPermission.KeySetAttr => (perms & Key.PermSetAttr) != 0,
            _ => throw new InvalidOperationException("unknown key permission"),
        };
    }
}
