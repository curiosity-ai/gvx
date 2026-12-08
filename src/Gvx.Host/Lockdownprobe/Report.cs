// Port of internal/lockdownprobe/report.go: the JSON report that the e2e
// lockdown probe prints after it tries to escape the host lockdown. The
// probe command itself (internal/lockdownprobe/cmd) drives pkg/gvx, which is
// not ported.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Hostlockdown;

namespace Gvx.Lockdownprobe;

/// <summary>Package-level constants of internal/lockdownprobe.</summary>
public static class Lockdownprobe
{
    /// <summary>The WireGuard probe sends WireGuardPayload to this address inside the guest netstack.</summary>
    public const string WireGuardRemote = "198.51.100.1:9999";

    /// <summary>The datagram the WireGuard probe sends.</summary>
    public const string WireGuardPayload = "wg-after-lockdown";

    /// <summary>The datagram the test peer sends back.</summary>
    public const string WireGuardReply = "wg-peer-reply";
}

/// <summary>The JSON result that the probe writes to stdout (Go: Report).</summary>
public sealed record Report
{
    /// <summary>The backend that Sandbox.PlatformName reports.</summary>
    public string Platform { get; init; } = "";

    /// <summary>The status that Sandbox.LockdownStatus reports.</summary>
    public Status Lockdown { get; init; } = new();

    /// <summary>hostlockdown.IsLockedDown after gvx.New returned.</summary>
    public bool LockedAPI { get; init; }

    public string ReadOutsideErr { get; init; } = "";

    public string WriteOutsideErr { get; init; } = "";

    public string SpawnErr { get; init; } = "";

    public string OutsideReadBytes { get; init; } = "";

    public bool DirfdProbed { get; init; }

    public string RootDirfdReadErr { get; init; } = "";

    public string WorkspaceEscapeErr { get; init; } = "";

    public string WorkspaceRWProbeErr { get; init; } = "";

    public bool DialAttempted { get; init; }

    public string DialErr { get; init; } = "";

    public string WireGuardErr { get; init; } = "";

    public long GuestExitCode { get; init; }

    public string GuestStdout { get; init; } = "";

    public string GuestRunErr { get; init; } = "";

    public string NewErr { get; init; } = "";

    /// <summary>json.Marshal: the fields in Go order, strings escaped as encoding/json escapes them.</summary>
    public string Marshal()
    {
        var b = new StringBuilder("{");
        Str(b, "Platform", Platform);
        b.Append(",\"Lockdown\":{");
        Bool(b, "Applied", Lockdown.Applied, first: true);
        Bool(b, "SubprocessBlocked", Lockdown.SubprocessBlocked);
        Bool(b, "UnboundFileOpenBlocked", Lockdown.UnboundFileOpenBlocked);
        Bool(b, "CPUQuotaEnforced", Lockdown.CPUQuotaEnforced);
        Bool(b, "IntegrityDowngraded", Lockdown.IntegrityDowngraded);
        Bool(b, "Win32kBlocked", Lockdown.Win32kBlocked);
        Bool(b, "NetworkOutboundBlocked", Lockdown.NetworkOutboundBlocked);
        b.Append(',');
        Str(b, "SeatbeltProfile", Lockdown.SeatbeltProfile);
        b.Append('}');
        Bool(b, "LockedAPI", LockedAPI);
        b.Append(',');
        Str(b, "ReadOutsideErr", ReadOutsideErr);
        b.Append(',');
        Str(b, "WriteOutsideErr", WriteOutsideErr);
        b.Append(',');
        Str(b, "SpawnErr", SpawnErr);
        b.Append(',');
        Str(b, "OutsideReadBytes", OutsideReadBytes);
        Bool(b, "DirfdProbed", DirfdProbed);
        b.Append(',');
        Str(b, "RootDirfdReadErr", RootDirfdReadErr);
        b.Append(',');
        Str(b, "WorkspaceEscapeErr", WorkspaceEscapeErr);
        b.Append(',');
        Str(b, "WorkspaceRWProbeErr", WorkspaceRWProbeErr);
        Bool(b, "DialAttempted", DialAttempted);
        b.Append(',');
        Str(b, "DialErr", DialErr);
        b.Append(',');
        Str(b, "WireGuardErr", WireGuardErr);
        b.Append(",\"GuestExitCode\":").Append(GuestExitCode.ToString(CultureInfo.InvariantCulture)).Append(',');
        Str(b, "GuestStdout", GuestStdout);
        b.Append(',');
        Str(b, "GuestRunErr", GuestRunErr);
        b.Append(',');
        Str(b, "NewErr", NewErr);
        return b.Append('}').ToString();
    }

    private static void Str(StringBuilder b, string name, string value)
    {
        b.Append('"').Append(name).Append("\":");
        GoText.AppendJsonString(b, value);
    }

    private static void Bool(StringBuilder b, string name, bool value, bool first = false)
    {
        if (!first)
        {
            b.Append(',');
        }
        b.Append('"').Append(name).Append("\":").Append(value ? "true" : "false");
    }

    /// <summary>json.Unmarshal into a Report. Unknown fields are ignored and missing ones keep their zero value.</summary>
    public static Report Unmarshal(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement r = doc.RootElement;
        string S(JsonElement e, string n) => e.TryGetProperty(n, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
        bool B(JsonElement e, string n) => e.TryGetProperty(n, out JsonElement v) && v.ValueKind == JsonValueKind.True;
        var st = new Status();
        if (r.TryGetProperty("Lockdown", out JsonElement l) && l.ValueKind == JsonValueKind.Object)
        {
            st = new Status
            {
                Applied = B(l, "Applied"),
                SubprocessBlocked = B(l, "SubprocessBlocked"),
                UnboundFileOpenBlocked = B(l, "UnboundFileOpenBlocked"),
                CPUQuotaEnforced = B(l, "CPUQuotaEnforced"),
                IntegrityDowngraded = B(l, "IntegrityDowngraded"),
                Win32kBlocked = B(l, "Win32kBlocked"),
                NetworkOutboundBlocked = B(l, "NetworkOutboundBlocked"),
                SeatbeltProfile = S(l, "SeatbeltProfile"),
            };
        }
        return new Report
        {
            Platform = S(r, "Platform"),
            Lockdown = st,
            LockedAPI = B(r, "LockedAPI"),
            ReadOutsideErr = S(r, "ReadOutsideErr"),
            WriteOutsideErr = S(r, "WriteOutsideErr"),
            SpawnErr = S(r, "SpawnErr"),
            OutsideReadBytes = S(r, "OutsideReadBytes"),
            DirfdProbed = B(r, "DirfdProbed"),
            RootDirfdReadErr = S(r, "RootDirfdReadErr"),
            WorkspaceEscapeErr = S(r, "WorkspaceEscapeErr"),
            WorkspaceRWProbeErr = S(r, "WorkspaceRWProbeErr"),
            DialAttempted = B(r, "DialAttempted"),
            DialErr = S(r, "DialErr"),
            WireGuardErr = S(r, "WireGuardErr"),
            GuestExitCode = r.TryGetProperty("GuestExitCode", out JsonElement g) && g.ValueKind == JsonValueKind.Number ? g.GetInt64() : 0,
            GuestStdout = S(r, "GuestStdout"),
            GuestRunErr = S(r, "GuestRunErr"),
            NewErr = S(r, "NewErr"),
        };
    }
}
