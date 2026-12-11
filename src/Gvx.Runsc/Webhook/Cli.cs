// Port of webhook/main.go and webhook/pkg/cli/cli.go: the binary that
// registers the gVisor admission webhook with the API server and serves it
// over HTTPS. Go reads the certificates in the injector's init, before the
// flags, and panics when one is missing.

using System.Globalization;
using System.Net;
using Gvx.Runsc;

namespace Gvx.Webhook;

/// <summary>Go: package cli of the webhook.</summary>
public static class WebhookCli
{
    /// <summary>Runs the binary with Go's os.Args and returns its exit code (Go: main).</summary>
    public static int Main(string[] osArgs)
    {
        GoProcess.Args = osArgs;
        WebhookCerts? certs = WebhookCerts.Load("", out string? panic);
        if (certs is null)
        {
            GoProcess.Stderr.Write($"panic: {panic}\n\ngoroutine 1 [running]:\nz.gfire.dev/gvx/webhook/pkg/injector.init.0()\n");
            return 2;
        }
        var flags = new FlagSet(osArgs[0], ErrorHandling.ExitOnError);
        StringValue address = flags.String("address", "", "The ip address the admission webhook serves on. If unspecified, a public address is selected automatically.");
        IntValue port = flags.Int("port", 0, "The port the admission webhook serves on.");
        StringValue podLabels = flags.String("pod-namespace-labels", "", "A comma-separated namespace label selector, the admission webhook will only take effect on pods in selected namespaces, e.g. `label1,label2`.");
        flags.Parse(osArgs[1..]);

        string? err = Run(certs, address, port.Value, podLabels.Value);
        if (err is not null)
        {
            Log.Warningf($"{err}");
            return 1;
        }
        return 0;
    }

    // Go: run.
    private static string? Run(WebhookCerts certs, StringValue address, long port, string podLabels)
    {
        Log.Infof($"Starting {Injector.Name}\n");
        KubeClient? client = KubeClient.InClusterConfig(out string? err);
        if (client is null)
        {
            return $"create in cluster config: {err}";
        }
        using (client)
        {
            err = Injector.CreateConfiguration(client, certs, Injector.ParsePodLabels(podLabels));
            if (err is not null)
            {
                return $"create webhook configuration: {err}";
            }
        }
        err = StartWebhookHttps(certs, address, port, null);
        if (err is not null)
        {
            return $"start webhook https server: {err}";
        }
        return null;
    }

    /// <summary>
    /// Go: startWebhookHTTPS. Serves until the process ends; onListening
    /// receives the server once it listens. Returns Go's error text.
    /// </summary>
    internal static string? StartWebhookHttps(WebhookCerts certs, StringValue address, long port, Action<WebhookServer>? onListening)
    {
        Log.Infof($"Starting HTTPS handler");
        try
        {
            if (address.Value.Length == 0)
            {
                IPAddress? ip = HostInterface.Choose(out string? err);
                if (ip is null)
                {
                    return $"select ip address: {err}";
                }
                address.Value = ip.ToString();
            }
            var cert = Injector.GetTlsCertificate(certs, out string? tlsErr);
            if (cert is null)
            {
                Log.Warningf($"Failed to generate X509 key pair: {tlsErr}");
                GoProcess.Exit(1);
                return null;
            }
            using var server = new WebhookServer(cert, body => Injector.Admit(body));
            if (port < 0 || port > 65535)
            {
                string hp = address.Value.Contains(':', StringComparison.Ordinal) ? $"[{address.Value}]" : address.Value;
                return $"start HTTPS handler: listen tcp: address {hp}:{port.ToString(CultureInfo.InvariantCulture)}: invalid port";
            }
            string? lerr = server.Listen(address.Value, (int)port);
            if (lerr is not null)
            {
                return $"start HTTPS handler: {lerr}";
            }
            onListening?.Invoke(server);
            server.Serve();
            return null;
        }
        finally
        {
            Log.Infof($"Stopping HTTPS handler");
        }
    }
}
