// Port of pkg/sentry/syscalls/linux/sys_key.go: keyctl(2) for session
// keyrings. Go's Debugf of unimplemented operations is not ported.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using static Gvx.Abi.Linux;
using AuthKey = Gvx.Sentry.Kernel.Auth.Key;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>keyctl(2).</summary>
    public static Errno Keyctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        switch (args[0].Int())
        {
            case KEYCTL_GET_KEYRING_ID:
                return KeyCtlGetKeyringID(t, args, out rval);
            case KEYCTL_DESCRIBE:
                return KeyctlDescribe(t, args, out rval);
            case KEYCTL_JOIN_SESSION_KEYRING:
                return KeyctlJoinSessionKeyring(t, args, out rval);
            case KEYCTL_SETPERM:
                return t.SetPermsOnKey(new KeySerial(args[1].Int()), new KeyPermissions(args[2].Uint64()));
        }
        UnimplementedCounter.Increment(sysno);
        return Errno.ENOSYS;
    }

    // Go: keyCtlGetKeyringID. The create argument is ignored: the session
    // keyring is created as needed.
    private static Errno KeyCtlGetKeyringID(KTask t, in SyscallArguments args, out ulong rval)
    {
        rval = 0;
        var keyID = new KeySerial(args[1].Int());
        if (keyID.Value <= 0 && keyID.Value != KEY_SPEC_SESSION_KEYRING)
        {
            // Other special keyrings are not implemented.
            return Errno.ENOSYS;
        }
        var err = t.LookupKey(keyID, out var key);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)(long)key!.ID.Value;
        return Errno.NOERRNO;
    }

    // Go: keyctlDescribe.
    private static Errno KeyctlDescribe(KTask t, in SyscallArguments args, out ulong rval)
    {
        rval = 0;
        var keyID = new KeySerial(args[1].Int());
        Addr bufPtr = args[2].Pointer();
        ulong bufSize = args[3].SizeT();
        if (bufSize > int.MaxValue)
        {
            bufSize = int.MaxValue;
        }
        var err = t.LookupKey(keyID, out var key);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] keyDesc = DescribeKey(t, key!);
        if (bufSize > 0)
        {
            int toWrite = (int)Math.Min((ulong)keyDesc.Length, bufSize);
            err = t.CopyOutBytes(bufPtr, keyDesc.AsSpan(0, toWrite), out _);
        }
        rval = (ulong)keyDesc.Length;
        return err;
    }

    // Formats "%s;%d;%d;%08x;%s\x00" of type, uid, gid, permissions, and description.
    private static byte[] DescribeKey(KTask t, AuthKey key)
    {
        var userns = t.UserNamespace();
        uint uid = userns.MapFromKUID(key.KUID).Value;
        uint gid = userns.MapFromKGID(key.KGID).Value;
        string head = string.Create(CultureInfo.InvariantCulture, $"{key.Type()};{uid};{gid};{key.Permissions().Value:x8};");
        var b = new byte[Encoding.ASCII.GetByteCount(head) + key.Description.Length + 1];
        int n = Encoding.ASCII.GetBytes(head, b);
        key.Description.CopyTo(b, n);
        return b;
    }

    // Go: keyctlJoinSessionKeyring.
    private static Errno KeyctlJoinSessionKeyring(KTask t, in SyscallArguments args, out ulong rval)
    {
        rval = 0;
        Addr keyDescPtr = args[1].Pointer();
        Errno err;
        AuthKey? key;
        if (keyDescPtr.Value == 0)
        {
            err = t.JoinSessionKeyring(null, out key);
        }
        else
        {
            err = t.CopyInString(keyDescPtr, AuthKey.MaxKeyDescSize, out var keyringDesc);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.JoinSessionKeyring(keyringDesc.Span.ToArray(), out key);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)(long)key!.ID.Value;
        return Errno.NOERRNO;
    }
}
