// Port of pkg/hostlockdown/token_windows.go.

using System.ComponentModel;
using System.Runtime.Versioning;
using Gvx.Interop;
using static Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Hostlockdown;

/// <summary>The SIDs of the primary token that later steps need (Go: tokenIdentity).</summary>
internal sealed class TokenIdentity
{
    public required byte[] User { get; init; }

    public required byte[] Logon { get; init; }

    public required (byte[] Sid, uint Attributes)[] Groups { get; init; }
}

/// <summary>The Windows lockdown steps; Hostlockdown calls them only on Windows.</summary>
[SupportedOSPlatform("windows")]
internal static partial class WinLockdown
{
    private const uint TokenAdjustPrivileges = 0x20;
    private const uint TokenAdjustDefault = 0x80;
    private const uint TokenQuery = 0x8;
    private const uint TokenDuplicate = 0x2;
    private const uint TokenImpersonate = 0x4;

    /// <summary>Go's text for a Windows syscall.Errno (FormatMessage).</summary>
    internal static string WinErrText(int code) => new Win32Exception(code).Message;

    private static TokenIdentity ReadTokenIdentity(nint token)
    {
        int err = Win32Lockdown.GetTokenUser(token, out byte[] user);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: GetTokenInformation(TokenUser): {WinErrText(err)}");
        }
        err = Win32Lockdown.GetTokenGroups(token, out (byte[] Sid, uint Attributes)[] groups);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: GetTokenInformation(TokenGroups): {WinErrText(err)}");
        }
        return new TokenIdentity { User = user, Groups = groups, Logon = FindLogonSID(groups) };
    }

    private static byte[] MustSid(string s) =>
        StringToSid(s) ?? throw new LockdownException($"hostlockdown: parse {s}: The security ID structure is invalid.");

    /// <summary>
    /// Grants GENERIC_ALL to user, SYSTEM, logon, and NULL_SID in the default
    /// DACL of token, so unnamed kernel objects that the process creates pass
    /// both access checks of a restricted token.
    /// </summary>
    private static void GrantDefaultDACL(nint token, TokenIdentity id)
    {
        byte[] systemSid = MustSid(LocalSystemSIDString);
        byte[] nullSid = MustSid(NullSIDString);
        int err = Win32Lockdown.GrantDefaultDacl(token, [id.User, systemSid, id.Logon, nullSid], GenericAll, out int step);
        if (err != 0)
        {
            string what = step switch
            {
                1 => "GetTokenInformation(TokenDefaultDacl)",
                2 => "build TokenDefaultDacl",
                _ => "SetTokenInformation(TokenDefaultDacl)",
            };
            throw new LockdownException($"hostlockdown: {what}: {WinErrText(err)}");
        }
    }

    /// <summary>Deletes every privilege from the live token with SE_PRIVILEGE_REMOVED.</summary>
    private static void RemoveAllTokenPrivileges(nint token)
    {
        int err = Win32Lockdown.RemoveAllPrivileges(token, out bool adjusted, out int lastErr);
        if (err != 0)
        {
            throw new LockdownException(adjusted
                ? $"hostlockdown: AdjustTokenPrivileges: {WinErrText(err)}"
                : $"hostlockdown: GetTokenInformation(TokenPrivileges): {WinErrText(err)}");
        }
        if (lastErr == Win32Lockdown.ErrorNotAllAssigned)
        {
            throw new LockdownException(
                $"hostlockdown: AdjustTokenPrivileges removed only part of the privileges: {WinErrText(lastErr)}");
        }
        VerifyNoPrivileges(token);
    }

    private static void VerifyNoPrivileges(nint token)
    {
        int err = Win32Lockdown.GetTokenPrivilegeCount(token, out uint n);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: re-read TokenPrivileges: {WinErrText(err)}");
        }
        if (n != 0)
        {
            throw new LockdownException($"hostlockdown: token still holds {n} privileges after removal");
        }
    }

    private static void LowerTokenIntegrityToUntrusted(nint token) =>
        LowerTokenIntegrity(token, UntrustedIntegritySID, UntrustedIntegrityRID);

    private static void LowerTokenIntegrity(nint token, string sidStr, uint rid)
    {
        byte[] target = MustSid(sidStr);
        int err = Win32Lockdown.SetIntegrityLevel(token, target);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: SetTokenInformation(TokenIntegrityLevel): {WinErrText(err)}");
        }
        err = Win32Lockdown.GetIntegrityLevel(token, out byte[] label);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: re-read TokenIntegrityLevel: {WinErrText(err)}");
        }
        if (!IsIntegritySID(label, rid))
        {
            throw new LockdownException($"hostlockdown: token integrity level is {SidString(label)} after lowering, want {sidStr}");
        }
    }

    /// <summary>
    /// Duplicates a privilege-stripped primary token into an impersonation
    /// token for the pinned-root file broker thread.
    /// </summary>
    private static nint CreateBrokerImpersonationToken(nint primary)
    {
        int err = Win32Lockdown.DuplicateImpersonation(primary, TokenImpersonate | TokenQuery, out nint imp);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: DuplicateTokenEx(broker): {WinErrText(err)}");
        }
        try
        {
            VerifyNoPrivileges(imp);
        }
        catch
        {
            Win32Lockdown.Close(imp);
            throw;
        }
        return imp;
    }

    /// <summary>
    /// The Untrusted-integrity impersonation token with deny-only user and
    /// group SIDs and NULL_SID as the sole restricting SID.
    /// </summary>
    private static nint CreateRestrictedImpersonationToken(nint primary, TokenIdentity id) =>
        BuildRestrictedImpersonationToken(primary, DenyOnlySIDs(id.User, id.Groups), [MustSid(NullSIDString)], UntrustedIntegritySID, UntrustedIntegrityRID);

    /// <summary>The Low-integrity NULL_SID restricted token of the thread sweeper.</summary>
    private static nint CreateSweeperImpersonationToken(nint primary, TokenIdentity id) =>
        BuildRestrictedImpersonationToken(primary, DenyOnlySIDs(id.User, id.Groups), [MustSid(NullSIDString)], LowIntegritySID, LowIntegrityRID);

    /// <summary>The Low-integrity restricted token of the network broker, which keeps Everyone.</summary>
    private static nint CreateNetBrokerImpersonationToken(nint primary, TokenIdentity id) =>
        BuildRestrictedImpersonationToken(primary, BuildDenyOnlySIDs(id.User, id.Groups, keepEveryone: true),
            [MustSid(NullSIDString), MustSid(EveryoneSIDString)], LowIntegritySID, LowIntegrityRID);

    private static nint BuildRestrictedImpersonationToken(nint primary, List<(byte[] Sid, uint Attributes)> deny, byte[][] restrict, string integritySid, uint integrityRid)
    {
        int err = Win32Lockdown.DuplicateImpersonation(primary, TokenDuplicate | TokenImpersonate | TokenQuery | TokenAdjustDefault, out nint imp);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: DuplicateTokenEx: {WinErrText(err)}");
        }
        nint restricted;
        try
        {
            LowerTokenIntegrity(imp, integritySid, integrityRid);
            err = Win32Lockdown.CreateRestrictedToken(imp, DisableMaxPrivilege, deny, restrict, out restricted);
            if (err != 0)
            {
                throw new LockdownException($"hostlockdown: CreateRestrictedToken: {WinErrText(err)}");
            }
        }
        finally
        {
            Win32Lockdown.Close(imp);
        }
        try
        {
            if (!Win32Lockdown.IsTokenRestricted(restricted))
            {
                throw new LockdownException("hostlockdown: IsTokenRestricted reports an unrestricted token");
            }
            VerifyNoPrivileges(restricted);
        }
        catch
        {
            Win32Lockdown.Close(restricted);
            throw;
        }
        return restricted;
    }

    private static nint OpenPrimaryToken()
    {
        int err = Win32Lockdown.OpenProcessToken(TokenAdjustPrivileges | TokenAdjustDefault | TokenQuery | TokenDuplicate, out nint token);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: OpenProcessToken: {WinErrText(err)}");
        }
        return token;
    }
}
