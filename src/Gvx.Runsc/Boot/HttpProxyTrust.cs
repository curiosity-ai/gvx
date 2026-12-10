// Guest trust for the C#-only HTTP egress proxy of runsc (docs/port/http-proxy.md).
// Go has no counterpart; without the CA annotation nothing here runs.
//
// runsc create puts the CA certificate (never its key) into the root
// container's spec. Before a container's init process starts, the Sentry
// adds the CA to the trust stores of the container root and the trust
// variables to the init process environment. With the root overlay (the
// default), changed copies go into the overlay's upper layer, which lives
// in memory or in a deleted file store; without it, or with a read-only
// root, generated files are mounted over the originals.

using Gvx.Hostcerts;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using ProxyFlags = Gvx.Runsc.Gofer.Net.RunscHttpProxy;
using X509Certificate2 = System.Security.Cryptography.X509Certificates.X509Certificate2;

namespace Gvx.Runsc.Boot;

public sealed partial class Loader
{
    // The CA of the sandbox, from the first container spec that carries it.
    private string? _httpProxyCAPem;
    private bool _httpProxyNoInstall;

    private void InstallHttpProxyTrust(IContext ctx, Credentials creds, ContainerInfo info, VirtualDentry root, CreateProcessArgs procArgs)
    {
        if (info.Spec?.Annotations is { } ann && ann.TryGetValue(ProxyFlags.CAAnnotation, out string? pem) && _httpProxyCAPem is null)
        {
            _httpProxyCAPem = pem;
            _httpProxyNoInstall = ann.ContainsKey(ProxyFlags.NoInstallAnnotation);
        }
        if (_httpProxyCAPem is null || _httpProxyNoInstall)
        {
            return;
        }
        byte[] der;
        try
        {
            using X509Certificate2 cert = X509Certificate2.CreateFromPem(_httpProxyCAPem);
            der = cert.RawData;
        }
        catch (System.Security.Cryptography.CryptographicException e)
        {
            throw new InvalidOperationException($"http proxy CA annotation: {e.Message}", e);
        }
        bool overlay = info.Conf.GetOverlay2().RootMount && !(info.Spec?.Root?.Readonly ?? false);
        var fs = new Gvx.Sdk.Sandbox.VfsTrustFS(ctx, K.VFS(), creds, root, mountOver: !overlay);
        ProxyTrustResult res = ProxyTrust.Install(fs, der, procArgs.Envv);
        foreach (string s in res.Skipped)
        {
            Log.Warningf($"http proxy: the container may not trust the sandbox CA through {s}");
        }
        var env = new List<string>(procArgs.Envv ?? []);
        foreach ((string k, string v) in res.Env)
        {
            string prefix = k + "=";
            if (!env.Exists(e => e.StartsWith(prefix, StringComparison.Ordinal)))
            {
                env.Add(prefix + v);
            }
        }
        procArgs.Envv = [.. env];
        Log.Infof($"http proxy: installed the sandbox CA into {res.Updated.Count} trust stores");
    }
}
