// The rungvx flags of the C#-only HTTP egress proxy (docs/port/http-proxy.md).
// The flags are hidden from usage text, so the help output stays Go's.

using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;
using Gvx.Runsc;
using Gvx.Sdk;
using SdkConfig = Gvx.Sdk.Config;

namespace Gvx.Rungvx;

internal static class RungvxHttpProxy
{
    /// <summary>Registers --http-policy-file, --http-ca-out, and --http-install-ca.</summary>
    public static void RegisterFlags(SandboxFlagValues f, FlagSet fs)
    {
        fs.StringVar(f.HttpPolicyFile, "http-policy-file", "", "Enable the HTTP egress proxy with the \"http\" policy of this JSON file (C#-only)");
        fs.StringVar(f.HttpCAOut, "http-ca-out", "", "Write the sandbox CA certificate of the HTTP proxy to this file in PEM (C#-only)");
        fs.BoolVar(f.HttpInstallCA, "http-install-ca", true, "Install the HTTP proxy CA into the guest's trust stores (C#-only)");
        fs.StringVar(f.HttpUpstreamCA, "http-upstream-ca", "", "Also trust the PEM roots of this file for upstream HTTPS servers (C#-only)");
        foreach (string n in (string[])["http-policy-file", "http-ca-out", "http-install-ca", "http-upstream-ca"])
        {
            fs.Lookup(n)!.Hidden = true;
        }
    }

    /// <summary>Reads the policy file and the CA output into cfg; a no-op without --http-policy-file.</summary>
    public static void Apply(SandboxFlagValues f, FlagSet fs, SdkConfig cfg)
    {
        bool visited = Rungvx.FlagVisited(fs, "http-policy-file");
        if (!visited)
        {
            if (Rungvx.FlagVisited(fs, "http-ca-out") || Rungvx.FlagVisited(fs, "http-install-ca") || Rungvx.FlagVisited(fs, "http-upstream-ca"))
            {
                throw new RungvxException("--http-ca-out, --http-install-ca, and --http-upstream-ca require --http-policy-file");
            }
            return;
        }
        if (cfg.NetworkMode != NetworkMode.NAT)
        {
            throw new RungvxException("--http-policy-file requires -net=nat");
        }
        string path = f.HttpPolicyFile.Value;
        byte[] data;
        try
        {
            using var fsr = new FileStream(path, FileMode.Open, FileAccess.Read);
            data = Rungvx.ReadLimited(fsr, HttpPolicy.MaxDocumentBytes + 1);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException($"--http-policy-file: {e.Message}");
        }
        if (HttpPolicy.ParseDocument(data, out NATPolicyConfig? nat, out byte[]? http) is { } err)
        {
            throw new RungvxException($"--http-policy-file: {err.Message}");
        }
        if (http is null)
        {
            throw new RungvxException("--http-policy-file: the document has no \"http\" member");
        }
        if (nat is not null)
        {
            if (cfg.NetworkPolicy is not null)
            {
                throw new RungvxException("--http-policy-file: the document has NAT sections, and --nat-policy-file is also set");
            }
            cfg.NetworkPolicy = nat;
        }
        var hc = new HttpProxyConfig { Policy = http, InstallTrust = f.HttpInstallCA.Value };
        if (f.HttpUpstreamCA.Value.Length != 0)
        {
            try
            {
                using var ufs = new FileStream(f.HttpUpstreamCA.Value, FileMode.Open, FileAccess.Read);
                hc.ExtraUpstreamRoots = Gvx.Hostcerts.Hostcerts.ParsePEM(Rungvx.ReadLimited(ufs, 4 << 20));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new RungvxException($"--http-upstream-ca: {e.Message}");
            }
            if (hc.ExtraUpstreamRoots.Count == 0)
            {
                throw new RungvxException("--http-upstream-ca: the file holds no PEM certificates");
            }
        }
        string caOut = f.HttpCAOut.Value;
        if (caOut.Length != 0)
        {
            try
            {
                // Opened now: the host lockdown forbids opening files later.
                hc.CAOut = new FileStream(caOut, FileMode.Create, FileAccess.Write, FileShare.Read);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new RungvxException($"--http-ca-out: {e.Message}");
            }
        }
        cfg.HttpProxy = hc;
    }
}
