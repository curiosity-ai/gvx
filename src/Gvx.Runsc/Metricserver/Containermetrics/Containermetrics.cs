// Port of runsc/metricserver/containermetrics/containermetrics.go: metric
// labels and metadata derived from containers.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Gvx.Runsc.Specutils;
using RunscContainer = Gvx.Runsc.Container.Container;

namespace Gvx.Runsc.Metricserver.Containermetrics;

/// <summary>Package functions of runsc/metricserver/containermetrics.</summary>
public static class Containermetrics
{
    /// <summary>
    /// The Prometheus labels that identify the sandbox of rootContainer:
    /// its ID, a stable iteration ID, and the pod name and namespace when set.
    /// </summary>
    public static Dictionary<string, string> SandboxPrometheusLabels(RunscContainer rootContainer)
    {
        Gvx.Runsc.Sandbox.Sandbox s = rootContainer.Sandbox!;
        var labels = new Dictionary<string, string>(4)
        {
            [Gvx.Prometheus.Prometheus.SandboxIDLabel] = s.ID,
        };

        // Compute iteration ID label in a stable manner.
        // This uses sha256(ID + ":" + creation time).
        labels[Gvx.Prometheus.Prometheus.IterationIDLabel] = IterationID(s.ID, rootContainer.CreatedAt);

        if (s.PodName.Length != 0)
        {
            labels[Gvx.Prometheus.Prometheus.PodNameLabel] = s.PodName;
        }
        if (s.Namespace.Length != 0)
        {
            labels[Gvx.Prometheus.Prometheus.NamespaceLabel] = s.Namespace;
        }
        return labels;
    }

    /// <summary>
    /// Metadata about the containers' specs: whether any runs as UID 0, the
    /// OCI version they share, and whether any uses nvproxy or the TPU proxy.
    /// </summary>
    public static Dictionary<string, string> ComputeSpecMetadata(IEnumerable<RunscContainer> allContainers)
    {
        const string unknownOCIVersion = "UNKNOWN";
        const string inconsistentOCIVersion = "INCONSISTENT";
        bool hasUID0Container = false;
        string ociVersion = unknownOCIVersion;
        bool hasNVProxy = false;
        bool hasTPUProxy = false;
        foreach (RunscContainer cont in allContainers)
        {
            if (cont.RunsAsUID0())
            {
                hasUID0Container = true;
            }
            if (ociVersion == unknownOCIVersion)
            {
                ociVersion = cont.Spec!.Version;
            }
            else if (ociVersion != cont.Spec!.Version)
            {
                ociVersion = inconsistentOCIVersion;
            }
            hasNVProxy = hasNVProxy || Annotation(cont, Specutils.Specutils.AnnotationNVProxy) == "true";
            hasTPUProxy = hasTPUProxy || Annotation(cont, Specutils.Specutils.AnnotationTPU) == "true";
        }
        return new Dictionary<string, string>
        {
            ["hasuid0"] = hasUID0Container ? "true" : "false",
            ["ociversion"] = ociVersion,
            ["nvproxy"] = hasNVProxy ? "true" : "false",
            ["tpuproxy"] = hasTPUProxy ? "true" : "false",
        };
    }

    private static string? Annotation(RunscContainer c, string key) =>
        c.Spec!.Annotations is { } a && a.TryGetValue(key, out string? v) ? v : null;

    /// <summary>The iteration ID label: sha256(ID + ":" + creation time), in base 36.</summary>
    internal static string IterationID(string id, Gvx.Time.GoTime createdAt)
    {
        byte[] sum = SHA256.HashData(Encoding.UTF8.GetBytes(id + ":" + UtcString(createdAt)));
        return FormatBase36(BinaryPrimitives.ReadUInt64BigEndian(sum));
    }

    /// <summary>Go's Time.UTC().String(): "2006-01-02 15:04:05.999999999 +0000 UTC".</summary>
    internal static string UtcString(Gvx.Time.GoTime t)
    {
        string s = t.UTC().FormatRfc3339Nano();
        // RFC 3339 in UTC ends with "Z"; Go's String puts a space for the "T".
        return s[..^1].Replace('T', ' ') + " +0000 UTC";
    }

    /// <summary>Go strconv.FormatUint(v, 36).</summary>
    internal static string FormatBase36(ulong v)
    {
        const string digits = "0123456789abcdefghijklmnopqrstuvwxyz";
        if (v == 0)
        {
            return "0";
        }
        Span<char> buf = stackalloc char[16];
        int i = buf.Length;
        while (v > 0)
        {
            buf[--i] = digits[(int)(v % 36)];
            v /= 36;
        }
        return new string(buf[i..]);
    }
}
