// The C#-only HTTP egress proxy in the runsc netgofer and its set-up in the
// runsc process that creates the sandbox (docs/port/http-proxy.md). Go has
// no counterpart. Nothing here runs unless --http-policy-file is set.
//
// The netgofer is the interception point of --network=sandbox: it is a host
// process outside the Sentry that terminates every guest TCP flow in its own
// netstack and dials the host. runsc create builds the CA, reads secrets
// and the host roots, and hands them to the netgofer through a memfd that
// it donates; the netgofer builds the proxy before it installs seccomp. The
// Sentry receives only the CA certificate, in a spec annotation, and
// installs it into the container's trust stores.

using System.Text;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;
using Gvx.Specs;
using Gvx.Tcpip;
using Gvx.Runsc.Gofer.Net.EgressFilter;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using EgressFilterT = Gvx.Runsc.Gofer.Net.EgressFilter.Filter;
using IpAddr = Gvx.GoNetip.Addr;
using TcpForwarderRequest = Gvx.Tcpip.Transport.Tcp.ForwarderRequest;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Runsc.Gofer.Net;

/// <summary>The runsc flags and the create-side set-up of the HTTP egress proxy.</summary>
public static class RunscHttpProxy
{
    /// <summary>The spec annotation that carries the CA certificate (PEM) to the Sentry.</summary>
    public const string CAAnnotation = "dev.gvx.http-proxy.ca";

    /// <summary>The spec annotation that turns off guest trust installation.</summary>
    public const string NoInstallAnnotation = "dev.gvx.http-proxy.no-install";

    private static readonly StringValue s_policyFile = new();
    private static readonly StringValue s_caOut = new();
    private static readonly StringValue s_upstreamCA = new();
    private static readonly BoolValue s_installCA = new();

    private static byte[]? s_blob;
    private static string? s_caPem;

    /// <summary>Registers the hidden global flags, so Go's usage text stays unchanged.</summary>
    public static void RegisterFlags(FlagSet fs)
    {
        fs.StringVar(s_policyFile, "http-policy-file", "", "Enable the HTTP egress proxy in the netgofer with the \"http\" policy of this JSON file (C#-only)");
        fs.StringVar(s_caOut, "http-ca-out", "", "Write the sandbox CA certificate of the HTTP proxy to this file in PEM (C#-only)");
        fs.StringVar(s_upstreamCA, "http-upstream-ca", "", "Also trust the PEM roots of this file for upstream HTTPS servers (C#-only)");
        fs.BoolVar(s_installCA, "http-install-ca", true, "Install the HTTP proxy CA into the container's trust stores (C#-only)");
        foreach (string n in (string[])["http-policy-file", "http-ca-out", "http-upstream-ca", "http-install-ca"])
        {
            fs.Lookup(n)!.Hidden = true;
        }
    }

    /// <summary>Whether the proxy is enabled for this invocation.</summary>
    public static bool Enabled => s_policyFile.Value.Length != 0;

    /// <summary>
    /// Validates the flags after the configuration is parsed. The proxy needs
    /// sandbox networking and turns the netgofer on.
    /// </summary>
    public static void Configure(Config conf)
    {
        if (!Enabled)
        {
            return;
        }
        if (conf.Network != NetworkType.Sandbox)
        {
            throw new RunscException("--http-policy-file requires --network=sandbox");
        }
        if (!conf.Netgofer.Enabled())
        {
            conf.Netgofer = NetgoferMode.Proxy;
        }
    }

    /// <summary>
    /// Prepares the proxy for a new root container (runsc create): reads the
    /// policy, the secrets, and the host roots, creates the CA, writes
    /// --http-ca-out, and adds the CA certificate to the spec.
    /// </summary>
    public static void PrepareSandbox(Spec spec)
    {
        if (!Enabled)
        {
            return;
        }
        byte[] doc = File.ReadAllBytes(s_policyFile.Value);
        if (HttpPolicy.ParseDocument(doc, out NATPolicyConfig? nat, out byte[]? http) is { } derr)
        {
            throw new RunscException("--http-policy-file: " + derr.Message);
        }
        if (http is null || nat is not null)
        {
            throw new RunscException("--http-policy-file: runsc takes a document with only the \"http\" member");
        }
        if (HttpPolicy.Compile(http, null, out CompiledHttpPolicy? p) is { } cerr)
        {
            throw new RunscException("--http-policy-file: " + cerr.Message);
        }
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        if (HttpPolicy.LoadSecrets(p!, k =>
        {
            string? v = Environment.GetEnvironmentVariable(k);
            if (v is not null)
            {
                env[k] = v;
            }
            return v;
        }, (path, limit) =>
        {
            byte[] b = HttpSecretStore.ReadHostFile(path, limit);
            files[path] = Convert.ToBase64String(b);
            return b;
        }, out _) is { } serr)
        {
            throw new RunscException(serr.Message);
        }
        List<byte[]> roots = Hostcerts.Hostcerts.Collect(null);
        if (s_upstreamCA.Value.Length != 0)
        {
            roots.AddRange(Hostcerts.Hostcerts.ParsePEM(File.ReadAllBytes(s_upstreamCA.Value)));
        }
        if (roots.Count == 0)
        {
            throw new RunscException("--http-policy-file: no host root certificates to validate upstream servers with");
        }
        using ProxyCertificateAuthority ca = ProxyCertificateAuthority.Create("gvx egress proxy CA " + Guid.NewGuid().ToString("N")[..12]);
        s_caPem = ca.Pem;
        if (s_caOut.Value.Length != 0)
        {
            File.WriteAllText(s_caOut.Value, s_caPem);
        }
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WritePropertyName("policy");
            w.WriteRawValue(http, skipInputValidation: false);
            w.WriteStartObject("env");
            foreach ((string k, string v) in env)
            {
                w.WriteString(k, v);
            }
            w.WriteEndObject();
            w.WriteStartObject("files");
            foreach ((string k, string v) in files)
            {
                w.WriteString(k, v);
            }
            w.WriteEndObject();
            w.WriteBase64String("ca_cert", ca.Der);
            w.WriteBase64String("ca_key", ca.ExportKeyPkcs8());
            w.WriteStartArray("roots");
            foreach (byte[] r in roots)
            {
                w.WriteBase64StringValue(r);
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        s_blob = ms.ToArray();
        spec.Annotations ??= [];
        spec.Annotations[CAAnnotation] = s_caPem;
        if (!s_installCA.Value)
        {
            spec.Annotations[NoInstallAnnotation] = "true";
        }
    }

    /// <summary>
    /// A memfd that holds the proxy configuration for the netgofer, or null
    /// when the proxy is off. The caller donates and closes it.
    /// </summary>
    public static FileStream? ConfigFile()
    {
        if (s_blob is null)
        {
            return null;
        }
        int fd = Gvx.Interop.Posix.MemfdCreate("gvx-http-proxy\0"u8, 1 /* MFD_CLOEXEC */);
        if (fd < 0)
        {
            throw new RunscException($"memfd_create: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
        }
        var f = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, true), FileAccess.ReadWrite, 1);
        f.Write(s_blob);
        f.Flush();
        f.Position = 0;
        return f;
    }
}

/// <summary>The proxy inside the netgofer.</summary>
internal sealed class NetgoferHttpProxy : IEgressDialer
{
    private const long DnsTimeoutNs = 5_000_000_000;

    private readonly HttpProxyEngine _engine;
    private readonly EgressFilterT? _filter;
    private readonly List<IpAddr> _nameservers = [];
    private readonly Dictionary<string, List<IpAddr>> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string, string, CancellationToken, (INetConn? Conn, GoError? Err)>? _dial;

    private NetgoferHttpProxy(HttpProxyEngine engine, EgressFilterT? filter, Func<string, string, CancellationToken, (INetConn? Conn, GoError? Err)>? dial)
    {
        _engine = engine;
        _filter = filter;
        _dial = dial;
    }

    /// <summary>The engine.</summary>
    public HttpProxyEngine Engine => _engine;

    /// <summary>
    /// Builds the proxy from the configuration runsc donated. It runs before
    /// seccomp: it reads the host resolver files and loads the TLS library.
    /// </summary>
    public static NetgoferHttpProxy Load(Stream config, EgressFilterT? filter, Func<string, string, CancellationToken, (INetConn? Conn, GoError? Err)>? dial)
    {
        using var ms = new MemoryStream();
        config.CopyTo(ms);
        using JsonDocument doc = JsonDocument.Parse(ms.ToArray());
        JsonElement root = doc.RootElement;
        byte[] policyJson = Encoding.UTF8.GetBytes(root.GetProperty("policy").GetRawText());
        var env = root.GetProperty("env").EnumerateObject().ToDictionary(static p => p.Name, static p => p.Value.GetString()!, StringComparer.Ordinal);
        var files = root.GetProperty("files").EnumerateObject().ToDictionary(static p => p.Name, static p => Convert.FromBase64String(p.Value.GetString()!), StringComparer.Ordinal);
        if (HttpPolicy.Compile(policyJson, null, out CompiledHttpPolicy? raw) is { } err ||
            HttpPolicy.LoadSecrets(raw!, k => env.GetValueOrDefault(k), (path, _) => files.TryGetValue(path, out byte[]? b) ? b : throw new IOException("not donated"), out HttpSecretStore secrets) is { } err2 ||
            HttpPolicy.Compile(policyJson, secrets, out CompiledHttpPolicy? policy) is { } err3)
        {
            throw new RunscException("http proxy: invalid configuration");
        }
        ProxyCertificateAuthority ca = ProxyCertificateAuthority.Import(root.GetProperty("ca_cert").GetBytesFromBase64(), root.GetProperty("ca_key").GetBytesFromBase64());
        var roots = root.GetProperty("roots").EnumerateArray().Select(static r => r.GetBytesFromBase64()).ToList();
        Gvx.Sdk.Sandbox.WarmTls(ca);
        var engine = new HttpProxyEngine(new HttpProxyOptions
        {
            Policy = policy!,
            Secrets = secrets,
            Authority = ca,
            Trust = new UpstreamTrust(roots),
            Audit = new LogAudit(),
        });
        var px = new NetgoferHttpProxy(engine, filter, dial);
        px.ReadResolverFiles();
        return px;
    }

    // Reads /etc/hosts and the nameservers of /etc/resolv.conf of the netgofer's view.
    private void ReadResolverFiles()
    {
        try
        {
            foreach (string line in File.ReadLines("/etc/resolv.conf").Take(256))
            {
                string[] f = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 2 && f[0] == "nameserver" && GvxSdkAddr(f[1], out IpAddr a) && _nameservers.Count < 3)
                {
                    _nameservers.Add(a);
                }
            }
        }
        catch (IOException)
        {
        }
        try
        {
            foreach (string line in File.ReadLines("/etc/hosts").Take(4096))
            {
                string l = line.Split('#')[0];
                string[] f = l.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (f.Length < 2 || !GvxSdkAddr(f[0], out IpAddr a))
                {
                    continue;
                }
                foreach (string name in f[1..])
                {
                    if (!_hosts.TryGetValue(name, out List<IpAddr>? list))
                    {
                        _hosts[name] = list = [];
                    }
                    list.Add(a);
                }
            }
        }
        catch (IOException)
        {
        }
    }

    private static Address ToAddress(IpAddr a)
    {
        IpAddr u = a.Unmap();
        return u.Is4 ? Address.AddrFrom4(u.AsSlice()) : Address.AddrFrom16(u.AsSlice());
    }

    private static bool GvxSdkAddr(string s, out IpAddr a)
    {
        try
        {
            a = GoNetip.ParseAddr(s);
            return true;
        }
        catch (GoNetipException)
        {
            a = default;
            return false;
        }
    }

    /// <summary>Serves one guest TCP connection that the proxy intercepts.</summary>
    public void Serve(TcpipStack st, CancellationToken ct, TcpForwarderRequest r)
    {
        TransportEndpointID id = r.ID();
        var wq = new Queue();
        if (r.CreateEndpoint(wq, out IEndpoint? ep) is not null)
        {
            r.Complete(true);
            return;
        }
        r.Complete(false);
        var c = new GonetTcpNetConn(new TcpConn(st.Clock(), wq, ep!));
        GoContext ctx = GoContext.WithCancel(GoContext.Background, out Action cancel);
        using CancellationTokenRegistration reg = ct.Register(cancel);
        try
        {
            _engine.Serve(ctx, new EgressFlow
            {
                Destination = GoNetip.ParseAddr(id.LocalAddress.ToString()),
                Port = id.LocalPort,
                Guest = c,
                Dialer = this,
            });
        }
        finally
        {
            cancel();
            c.Close();
        }
    }

    /// <summary>Dials host:port: names resolve through /etc/hosts, then DNS; every address passes the egress filter.</summary>
    public GoError? Dial(GoContext ctx, string host, int port, out INetConn? conn)
    {
        conn = null;
        List<IpAddr> addrs = GvxSdkAddr(host, out IpAddr lit) ? [lit] : Resolve(host);
        if (addrs.Count == 0)
        {
            return new GoError($"lookup {host}: no addresses");
        }
        GoError? last = null;
        foreach (IpAddr a in addrs)
        {
            Address ta = ToAddress(a);
            if (!_filter.Allows(ta, (ushort)port))
            {
                last = new GoError($"{a} is not an allowed destination");
                continue;
            }
            string target = a.Unmap().Is6 ? $"[{a}]:{port}" : $"{a}:{port}";
            (INetConn? c, GoError? err) = _dial is not null ? _dial("tcp", target, ctx.Done) : HostSocketConn.Dial("tcp", target, ta, (ushort)port, Netgofer.DefaultDialTimeoutNs, Netgofer.KeepAlivePeriodNs, ctx.Done);
            if (err is null && c is not null)
            {
                conn = c;
                return null;
            }
            last = err;
        }
        return last;
    }

    private List<IpAddr> Resolve(string name)
    {
        if (_hosts.TryGetValue(name, out List<IpAddr>? h))
        {
            return h;
        }
        var addrs = new List<IpAddr>();
        foreach (ushort qt in (ushort[])[1, 28])
        {
            byte[]? q = EgressDnsClient.BuildQuery(name, qt, (ushort)Random.Shared.Next(1, 65536));
            if (q is null)
            {
                return addrs;
            }
            foreach (IpAddr ns in _nameservers)
            {
                Address na = ToAddress(ns);
                (INetConn? c, GoError? err) = HostSocketConn.Dial("udp", ns.Is6 ? $"[{ns}]:53" : $"{ns}:53", na, 53, DnsTimeoutNs, 0, CancellationToken.None);
                if (err is not null || c is null)
                {
                    continue;
                }
                try
                {
                    c.SetReadDeadline(DateTime.UtcNow.AddSeconds(5));
                    if (c.Write(q, out _) is not null)
                    {
                        continue;
                    }
                    byte[] resp = new byte[1500];
                    if (c.Read(resp, out int n) is null && n > 0)
                    {
                        EgressDnsClient.ParseAddresses(resp[..n], q, qt, addrs);
                        break;
                    }
                }
                finally
                {
                    c.Close();
                }
            }
        }
        return addrs;
    }

    /// <summary>Writes decisions to the netgofer log.</summary>
    private sealed class LogAudit : IHttpAuditSink
    {
        public void Record(in HttpAuditRecord r) =>
            Log.Infof($"http proxy: {r.Action} {r.Scheme} {r.Method} {r.Host}:{r.Port}{r.Path} rule={r.Rule} status={r.Status} {r.Reason}");
    }
}
