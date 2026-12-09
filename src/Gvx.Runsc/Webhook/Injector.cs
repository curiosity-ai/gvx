// Port of webhook/pkg/injector (webhook.go, certs.go): the admission
// handler that sets a pod's runtimeClassName to gvisor and drops SELinux
// options, answering with a JSON patch, and the registration of the
// MutatingWebhookConfiguration.

using System.Security.Cryptography.X509Certificates;
using Gvx.Runsc;

namespace Gvx.Webhook;

/// <summary>A Go panic in the handler; Go's http.Server recovers it and drops the connection.</summary>
internal sealed class WebhookPanicException(string message) : Exception(message);

/// <summary>The test certificates the injector reads from the working directory (Go: certs.go).</summary>
internal sealed class WebhookCerts
{
    public required byte[] CaKey { get; init; }

    public required byte[] CaCert { get; init; }

    public required byte[] ServerKey { get; init; }

    public required byte[] ServerCert { get; init; }

    /// <summary>
    /// Reads caKey.pem, caCert.pem, serverKey.pem, and serverCert.pem from
    /// dir. Returns null and Go's panic text on the first failure.
    /// </summary>
    public static WebhookCerts? Load(string dir, out string? panic)
    {
        panic = null;
        var files = new byte[4][];
        string[] names = ["caKey.pem", "caCert.pem", "serverKey.pem", "serverCert.pem"];
        Exception? first = null;
        for (int i = 0; i < names.Length; i++)
        {
            string path = dir.Length == 0 ? names[i] : Path.Combine(dir, names[i]);
            try
            {
                files[i] = GoOs.ReadFile(path);
            }
            catch (Exception e) when (e is GoPathError or RunscException)
            {
                // Go reports the path as given, relative to the directory.
                first ??= new RunscException(e.Message.Replace(path, names[i], StringComparison.Ordinal));
                files[i] = [];
            }
        }
        if (first is not null)
        {
            panic = $"unable to create certificates: {first.Message}";
            return null;
        }
        return new WebhookCerts { CaKey = files[0], CaCert = files[1], ServerKey = files[2], ServerCert = files[3] };
    }
}

/// <summary>Go: package injector.</summary>
internal static class Injector
{
    /// <summary>The name of the admission webhook service (Go: Name).</summary>
    public const string Name = "gvisor-injection-admission-webhook";

    private const string ServiceNamespace = "e2e";

    private const string FullName = Name + "." + ServiceNamespace + ".svc";

    /// <summary>
    /// Go: GetTLSConfig. Returns the server certificate, or null and Go's
    /// error text when the key pair does not load.
    /// </summary>
    public static X509Certificate2? GetTlsCertificate(WebhookCerts certs, out string? err)
    {
        err = null;
        try
        {
            using var pem = X509Certificate2.CreateFromPem(
                System.Text.Encoding.ASCII.GetString(certs.ServerCert),
                System.Text.Encoding.ASCII.GetString(certs.ServerKey));
            // SslStream on Linux needs the key in an exportable store form.
            return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            err = "tls: failed to find any PEM data in certificate input";
            return null;
        }
    }

    /// <summary>
    /// Go: Admit. Decodes an AdmissionReview from body and returns the HTTP
    /// status and response body. Throws <see cref="WebhookPanicException"/>
    /// where Go panics (a review without a request).
    /// </summary>
    public static (int Status, byte[] Body) Admit(ReadOnlySpan<byte> body)
    {
        object? review = null;
        if (!GoJsonDecode.DecodeFirst(body, K8sTypes.AdmissionReview, ref review))
        {
            Log.Infof($"Failed with error (invalid AdmissionReview) to decode Admit request");
            return (400, []);
        }
        var r = review as GoStruct ?? new GoStruct(K8sTypes.AdmissionReview);
        if (r["Request"] is not GoPtr reqPtr)
        {
            throw new WebhookPanicException("runtime error: invalid memory address or nil pointer dereference");
        }
        var req = reqPtr.V as GoStruct ?? new GoStruct(K8sTypes.AdmissionReview.Fields[K8sTypes.AdmissionReview.IndexOf("Request")].Type.Elem!);
        reqPtr.V = req;
        GoStruct? resp = AdmitPod(req, out string? err);
        if (err is not null)
        {
            Log.Warningf($"admitPod failed: {err}");
            GoType respType = r.Type.Fields[r.Type.IndexOf("Response")].Type.Elem!;
            resp = new GoStruct(respType);
            GoType statusType = respType.Fields[respType.IndexOf("Result")].Type.Elem!;
            var status = new GoStruct(statusType);
            status["Reason"] = "Invalid";
            status["Message"] = err;
            resp["Result"] = new GoPtr(status);
        }
        r["Response"] = new GoPtr(resp);
        byte[]? b = GoJsonEncode.Marshal(r, K8sTypes.AdmissionReview);
        if (b is null)
        {
            Log.Warningf($"Failed with error (marshal) to marshal response");
            return (500, []);
        }
        return (200, b);
    }

    // Go: admitPod.
    private static GoStruct? AdmitPod(GoStruct req, out string? err)
    {
        err = null;
        var gvr = req["Resource"] as GoStruct;
        string group = gvr?.Str("Group") ?? "";
        string version = gvr?.Str("Version") ?? "";
        string resource = gvr?.Str("Resource") ?? "";
        if (group != "" || version != "v1" || resource != "pods")
        {
            err = $"unexpected resource {{Group:{group} Version:{version} Resource:{resource}}} in pod admission";
            return null;
        }
        byte[] raw = req["Object"] as byte[] ?? [];
        object? podObj = null;
        if (!GoJsonDecode.Unmarshal(raw, K8sTypes.Pod, ref podObj))
        {
            err = $"failed to decode pod object {req.Str("Namespace")}/{req.Str("Name")}";
            return null;
        }
        var pod = podObj as GoStruct ?? new GoStruct(K8sTypes.Pod);
        var meta = pod["ObjectMeta"] as GoStruct;
        string ns = meta?.Str("Namespace") ?? "";
        string name = meta?.Str("Name") ?? "";
        string generateName = meta?.Str("GenerateName") ?? "";
        UpdatePod(pod);
        byte[]? newBytes = GoJsonEncode.Marshal(pod, K8sTypes.Pod);
        byte[]? patch = newBytes is null ? null : JsonPatch.CreatePatchJson(raw, newBytes);
        if (patch is null)
        {
            err = $"failed to create patch for pod {ns}/{name} (generatedName: {generateName})";
            return null;
        }
        Log.Debugf($"Patched pod {ns}/{name} (generateName: {generateName})");
        GoType respType = K8sTypes.AdmissionReview.Fields[K8sTypes.AdmissionReview.IndexOf("Response")].Type.Elem!;
        var resp = new GoStruct(respType);
        resp["Allowed"] = true;
        resp["Patch"] = patch;
        resp["PatchType"] = new GoPtr("JSONPatch");
        return resp;
    }

    // Go: updatePod.
    private static void UpdatePod(GoStruct pod)
    {
        GoType specType = pod.Type.Fields[pod.Type.IndexOf("Spec")].Type;
        var spec = pod["Spec"] as GoStruct ?? new GoStruct(specType);
        pod["Spec"] = spec;
        spec["RuntimeClassName"] = new GoPtr("gvisor");

        // SELinux tests do not run on gvisor; the options only help volume
        // tests on SELinux hosts and can be dropped.
        if (spec["SecurityContext"] is GoPtr { V: GoStruct psc } && psc["SELinuxOptions"] is not null)
        {
            psc["SELinuxOptions"] = null;
        }
        foreach (string list in new[] { "Containers", "InitContainers" })
        {
            if (spec[list] is not List<object?> containers)
            {
                continue;
            }
            foreach (object? c in containers)
            {
                if (c is GoStruct cs && cs["SecurityContext"] is GoPtr { V: GoStruct sc } && sc["SELinuxOptions"] is not null)
                {
                    sc["SELinuxOptions"] = null;
                }
            }
        }
    }

    /// <summary>
    /// Go: parsePodLabels in webhook/pkg/cli: one Exists requirement per
    /// comma-separated key.
    /// </summary>
    public static GoStruct ParsePodLabels(string podLabels)
    {
        GoType selType = SelectorType();
        var sel = new GoStruct(selType);
        GoType reqType = selType.Fields[selType.IndexOf("MatchExpressions")].Type.Elem!;
        var exprs = new List<object?>();
        foreach (string s in podLabels.Split(','))
        {
            var r = new GoStruct(reqType);
            r["Key"] = GoText.TrimSpace(s);
            r["Operator"] = "Exists";
            exprs.Add(r);
        }
        sel["MatchExpressions"] = exprs;
        return sel;
    }

    private static GoType WebhookType()
    {
        GoType cfg = K8sTypes.MutatingWebhookConfiguration;
        return cfg.Fields[cfg.IndexOf("Webhooks")].Type.Elem!;
    }

    private static GoType SelectorType() => WebhookType().Fields[WebhookType().IndexOf("NamespaceSelector")].Type.Elem!;

    /// <summary>
    /// Go: CreateConfiguration. Registers the webhook with the API server;
    /// an existing configuration counts as success. Returns Go's error text,
    /// or null.
    /// </summary>
    public static string? CreateConfiguration(KubeClient client, WebhookCerts certs, GoStruct selector)
    {
        byte[] body = KubeProto.MutatingWebhookConfiguration(Name, FullName, Name, ServiceNamespace, certs.CaCert, selector);
        Log.Infof($"Creating MutatingWebhookConfiguration {GoText.Quote(Name)}");
        string? err = client.Create("admissionregistration.k8s.io", "v1beta1", "mutatingwebhookconfigurations", body, out bool alreadyExists);
        if (err is not null)
        {
            if (!alreadyExists)
            {
                return $"failed to create MutatingWebhookConfiguration {GoText.Quote(Name)}: {err}";
            }
            Log.Infof($"MutatingWebhookConfiguration {GoText.Quote(Name)} already exists; use the existing one");
        }
        return null;
    }
}
