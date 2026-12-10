// The HTTP egress proxy of the SDK: configuration, start-up before the host
// lockdown, guest trust installation, guest environment, and the control
// methods net.http_policy_get and net.http_policy_set. This is a C#-only
// feature with no Go source; see docs/port/http-proxy.md. With
// Config.HttpProxy null, nothing here runs and the SDK behaves as Go's.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Hostcerts;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using GvxStream = Gvx.GvxControl.Stream;
using IContext = Gvx.IContext;
using Linux = Gvx.Abi.Linux;
using VfsMount = Gvx.Sentry.Vfs.Mount;

namespace Gvx.Sdk;

/// <summary>Enables the HTTP egress proxy (C#-only; docs/port/http-proxy.md).</summary>
public sealed class HttpProxyConfig
{
    /// <summary>The "http" member of a policy document, as JSON.</summary>
    public required byte[] Policy;

    /// <summary>Install the sandbox CA into the guest's trust stores and environment (default true).</summary>
    public bool InstallTrust = true;

    /// <summary>The most leaf certificates the CA caches.</summary>
    public int LeafCacheSize = 1024;

    /// <summary>Upstream roots in DER; null reads the host's roots before the lockdown.</summary>
    public List<byte[]>? UpstreamRoots;

    /// <summary>Roots in DER trusted for upstream servers in addition to UpstreamRoots or the host's (private CAs).</summary>
    public List<byte[]>? ExtraUpstreamRoots;

    /// <summary>Reads host environment variables for secrets; null uses the process environment.</summary>
    public Func<string, string?>? Getenv;

    /// <summary>Receives the CA certificate in PEM before the lockdown, or null. The caller closes it.</summary>
    public System.IO.Stream? CAOut;

    /// <summary>The policy compiled during normalization (without secrets).</summary>
    internal CompiledHttpPolicy? Compiled;
}

public sealed partial class Config
{
    /// <summary>Validates HttpProxy during normalization.</summary>
    private void NormalizeHttpProxy()
    {
        if (HttpProxy is null)
        {
            return;
        }
        if (NetworkMode != Sdk.NetworkMode.NAT)
        {
            throw Invalid($"{IC}: HttpProxy requires network mode \"nat\"");
        }
        if (StreamInterceptor is not null)
        {
            throw Invalid($"{IC}: HttpProxy and a custom stream interceptor cannot be combined");
        }
        if (HttpPolicy.Compile(HttpProxy.Policy, null, out CompiledHttpPolicy? compiled) is { } err)
        {
            throw Invalid($"{IC}: {err.Message}", GvxErrors.Of(err));
        }
        HttpProxy.Compiled = compiled;
    }
}

/// <summary>Records proxy decisions as sandbox events of type "http".</summary>
internal sealed class SandboxHttpAudit(Sandbox sb) : IHttpAuditSink
{
    public void Record(in HttpAuditRecord r)
    {
        var attrs = new Dictionary<string, string>
        {
            ["scheme"] = r.Scheme,
            ["host"] = r.Host,
            ["port"] = GvxSdk.Itoa(r.Port),
        };
        if (r.Method.Length != 0)
        {
            attrs["method"] = r.Method;
        }
        if (r.Path.Length != 0)
        {
            attrs["path"] = r.Path;
        }
        if (r.Rule.Length != 0)
        {
            attrs["rule"] = r.Rule;
        }
        if (r.Status != 0)
        {
            attrs["status"] = GvxSdk.Itoa(r.Status);
        }
        if (r.Reason.Length != 0)
        {
            attrs["reason"] = r.Reason;
        }
        sb.EmitEvent("http", r.Action, attrs);
    }
}

public sealed partial class Sandbox
{
    private HttpProxyEngine? _httpProxy;
    private ProxyCertificateAuthority? _proxyCA;
    private List<KeyValuePair<string, string>>? _proxyEnv;

    /// <summary>The PEM of the sandbox CA, or null when the HTTP proxy is off.</summary>
    public string? HttpProxyCAPem => _proxyCA?.Pem;

    /// <summary>The trust stores that the guest root was given the CA in (after Run starts).</summary>
    public IReadOnlyList<string> HttpProxyTrustUpdates { get; private set; } = [];

    /// <summary>
    /// Builds the proxy before the lockdown: reads the secrets, collects the
    /// host roots, creates the CA, and loads the TLS stack so that no file
    /// needs to open after the lockdown.
    /// </summary>
    private void InitHttpProxy()
    {
        HttpProxyConfig? hc = _cfg.HttpProxy;
        if (hc is null)
        {
            return;
        }
        CompiledHttpPolicy unchecked_ = hc.Compiled!;
        Func<string, string?> getenv = hc.Getenv ?? Environment.GetEnvironmentVariable;
        if (HttpPolicy.LoadSecrets(unchecked_, getenv, HttpSecretStore.ReadHostFile, out HttpSecretStore secrets) is { } serr)
        {
            throw new GvxException("gvx: " + serr.Message);
        }
        if (HttpPolicy.Compile(hc.Policy, secrets, out CompiledHttpPolicy? policy) is { } cerr)
        {
            throw new GvxException("gvx: " + cerr.Message);
        }
        List<byte[]> roots;
        try
        {
            roots = hc.UpstreamRoots ?? Hostcerts.Hostcerts.Collect(null);
            roots = [.. roots, .. hc.ExtraUpstreamRoots ?? []];
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            throw GvxErrors.Errorf($"gvx: read the host root certificates for the HTTP proxy: {e.Message}", e);
        }
        var trust = new UpstreamTrust(roots);
        if (trust.Count == 0)
        {
            throw new GvxException("gvx: the HTTP proxy found no host root certificates to validate upstream servers with");
        }
        string name = "gvx egress proxy CA " + (_cfg.Name.Length != 0 ? _cfg.Name : Guid.NewGuid().ToString("N")[..12]);
        _proxyCA = ProxyCertificateAuthority.Create(name.Length > 64 ? name[..64] : name, hc.LeafCacheSize);
        WarmTls(_proxyCA);
        if (hc.CAOut is { } caOut)
        {
            caOut.Write(System.Text.Encoding.ASCII.GetBytes(_proxyCA.Pem));
            caOut.Flush();
        }
        _httpProxy = new HttpProxyEngine(new HttpProxyOptions
        {
            Policy = policy!,
            Secrets = secrets,
            Authority = _proxyCA,
            Trust = trust,
            Audit = new SandboxHttpAudit(this),
            Diagnostics = Environment.GetEnvironmentVariable("GVX_HTTP_PROXY_DEBUG") == "1" ? static m => Console.Error.WriteLine(m) : null,
        });
    }

    /// <summary>
    /// Runs one TLS handshake over loopback before the lockdown, so that the
    /// TLS library, its configuration, and the chain builder are loaded.
    /// </summary>
    internal static void WarmTls(ProxyCertificateAuthority ca)
    {
        using var ln = new TcpListener(IPAddress.Loopback, 0);
        ln.Start();
        using var client = new TcpClient(AddressFamily.InterNetwork);
        client.Connect((IPEndPoint)ln.LocalEndpoint);
        using TcpClient server = ln.AcceptTcpClient();
        using var sslServer = new SslStream(server.GetStream());
        using var sslClient = new SslStream(client.GetStream());
        Task st = sslServer.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = ca.Leaf("warmup.invalid"),
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        });
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true };
        policy.CustomTrustStore.Add(ca.Certificate);
        sslClient.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = "warmup.invalid",
            CertificateChainPolicy = policy,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        });
        st.GetAwaiter().GetResult();
    }

    /// <summary>The egress proxy for NATConfig, or null.</summary>
    private IEgressProxy? EgressProxy() => _httpProxy;

    /// <summary>Installs the CA into the trust stores of the guest root (after the root mounts).</summary>
    private void InstallProxyTrust(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        if (_proxyCA is null || !_cfg.HttpProxy!.InstallTrust)
        {
            return;
        }
        var fs = new VfsTrustFS(sctx, vfsObj, creds, root, mountOver: _rootVolume is not null);
        ProxyTrustResult res;
        try
        {
            res = ProxyTrust.Install(fs, _proxyCA.Der, _cfg.Envv);
        }
        finally
        {
            fs.Release();
        }
        HttpProxyTrustUpdates = res.Updated;
        _proxyEnv = res.Env;
        if (_cfg.Warnings is { } w && res.Skipped.Count != 0)
        {
            var sw = new StreamWriter(w) { AutoFlush = true };
            foreach (string s in res.Skipped)
            {
                sw.WriteLine("gvx: http proxy: the guest may not trust the sandbox CA through " + s);
            }
        }
    }

    /// <summary>Adds the proxy's trust variables that env does not set yet.</summary>
    internal List<string> ApplyProxyEnv(List<string> env)
    {
        if (_proxyEnv is null || _proxyEnv.Count == 0)
        {
            return env;
        }
        var outEnv = new List<string>(env);
        foreach ((string k, string v) in _proxyEnv)
        {
            string prefix = k + "=";
            if (!env.Exists(e => e.StartsWith(prefix, StringComparison.Ordinal)))
            {
                outEnv.Add(prefix + v);
            }
        }
        return outEnv;
    }

    /// <summary>Refuses a checkpoint while the proxy holds a CA key that must never be saved.</summary>
    private void CheckHttpProxyCheckpoint()
    {
        if (_httpProxy is not null)
        {
            throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: checkpoints are not supported while the HTTP egress proxy is enabled", GvxErrors.ErrInvalidConfig);
        }
    }

    /// <summary>The control capabilities of the proxy, derived from the NAT policy capabilities.</summary>
    private void AddHttpProxyCapabilities(List<string> caps, Config cfg)
    {
        if (_httpProxy is null)
        {
            return;
        }
        List<string> allowed = ControlProtocol.FilterCapabilities([Cap.NATPolicyRead, Cap.NATPolicyWrite], cfg.ControlPolicy, cfg.ControlDisable);
        if (allowed.Contains(Cap.NATPolicyRead))
        {
            caps.Add(Cap.HttpPolicyRead);
        }
        if (allowed.Contains(Cap.NATPolicyWrite))
        {
            caps.Add(Cap.HttpPolicyWrite);
        }
    }

    // net.http_policy_get: the current "http" member as given.
    private void HandleHttpPolicyGet(GvxStream stream)
    {
        HttpProxyEngine px = _httpProxy ?? throw ControlErrors.New(ErrorCode.Unsupported, "the HTTP proxy is not enabled for this sandbox");
        stream.Reply(new NATPolicyState { Policy = px.Policy.Source });
    }

    // net.http_policy_set: compiles the new member against the secrets read at start, then swaps it in.
    private void HandleHttpPolicySet(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        HttpProxyEngine px = _httpProxy ?? throw ControlErrors.New(ErrorCode.Unsupported, "the HTTP proxy is not enabled for this sandbox");
        NATPolicyState req = DecodeParams<NATPolicyState>(raw);
        if (HttpPolicy.Compile(req.Policy ?? [], px.Secrets, out CompiledHttpPolicy? compiled) is { } err)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, err.Message);
        }
        if (ctx.IsCancellationRequested)
        {
            throw CtxErr();
        }
        px.Replace(compiled!);
        EmitEvent("http", "policy_set", new Dictionary<string, string> { ["rules"] = GvxSdk.Itoa(compiled!.Rules.Length) });
        stream.Reply(new NATPolicyState { Policy = compiled.Source });
    }

    /// <summary>The guest root seen by the trust installer.</summary>
    internal sealed class VfsTrustFS(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, bool mountOver) : ITrustFS
    {
        private readonly List<IDisposable> _held = [];

        public byte[]? Read(string path, int limit)
        {
            PathOperation pop = GvxSdk.Pop(root, path, true);
            if (vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Gvx.Abi.Statx st) != Errno.NOERRNO ||
                (st.Mode & Linux.S_IFMT) != Linux.S_IFREG)
            {
                return null;
            }
            return GvxSdk.ReadGuestFile(sctx, vfsObj, creds, root, path, limit);
        }

        public bool IsDir(string path)
        {
            PathOperation pop = GvxSdk.Pop(root, path, true);
            return vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Gvx.Abi.Statx st) == Errno.NOERRNO &&
                (st.Mode & Linux.S_IFMT) == Linux.S_IFDIR;
        }

        public IReadOnlyList<string> List(string dir)
        {
            var names = new List<string>();
            PathOperation pop = GvxSdk.Pop(root, dir, true);
            var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
            if (vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out FileDescription? fd) != Errno.NOERRNO)
            {
                return names;
            }
            try
            {
                fd!.IterDirents(sctx, new IterDirentsCallbackFunc(d =>
                {
                    string name = d.Name.ToString();
                    if (name is not "." and not ".." && names.Count < 256)
                    {
                        names.Add(name);
                    }
                    return Errno.NOERRNO;
                }));
            }
            finally
            {
                fd!.DecRef(sctx);
            }
            names.Sort(StringComparer.Ordinal);
            return names;
        }

        public void Replace(string path, byte[] data)
        {
            if (!mountOver)
            {
                // The overlay copies the file up into the memory-backed upper layer.
                GvxSdk.VfsWriteFileLinks(sctx, vfsObj, creds, root, path, data, 0x1A4, true);
                return;
            }
            GvxSdk.MountGeneratedFile(sctx, vfsObj, creds, root, path, data);
        }

        public bool Create(string path, byte[] data)
        {
            if (mountOver)
            {
                // A persistent root must not change; new files have no place to go.
                return false;
            }
            GvxSdk.VfsWriteFileLinks(sctx, vfsObj, creds, root, path, data, 0x1A4, false);
            return true;
        }

        public void Release()
        {
            foreach (IDisposable d in _held)
            {
                d.Dispose();
            }
        }
    }
}

public static partial class GvxSdk
{
    /// <summary>
    /// The host calls that TLS interception adds after the lockdown: .NET's
    /// certificate chain builder checks whether the system and user stores
    /// changed with stat calls. Landlock still denies opening them, which the
    /// chain builder treats as an unchanged empty store.
    /// </summary>
    internal static Gvx.Seccomp.SyscallRules HttpProxySeccompRules()
    {
        bool x64 = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;
        var rules = new Dictionary<ulong, Gvx.Seccomp.ISyscallRule>
        {
            [x64 ? 262UL : 79UL] = new Gvx.Seccomp.MatchAll(), // newfstatat
            [x64 ? 332UL : 291UL] = new Gvx.Seccomp.MatchAll(), // statx
        };
        if (x64)
        {
            rules[4] = new Gvx.Seccomp.MatchAll(); // stat
            rules[6] = new Gvx.Seccomp.MatchAll(); // lstat
        }
        return new Gvx.Seccomp.SyscallRules(rules);
    }

    /// <summary>
    /// Mounts a read-only file that holds data over the existing file at
    /// path, from a private tmpfs, so that the filesystem below stays unchanged.
    /// </summary>
    internal static void MountGeneratedFile(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string path, byte[] data)
    {
        Errno err = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", RootUpperOptions(), out Filesystem? fs, out Dentry? rootDentry);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException($"create tmpfs: {err.Message()}", err);
        }
        VfsMount tmp = vfsObj.NewDisconnectedMount(fs!, rootDentry, default);
        fs!.DecRef(sctx);
        var tmpRoot = new VirtualDentry(tmp, rootDentry!);
        try
        {
            VfsWriteFileLinks(sctx, vfsObj, creds, tmpRoot, "/f", data, 0x1A4, false);
            PathOperation src = Pop(tmpRoot, "/f", false);
            PathOperation dst = Pop(root, path, true);
            err = vfsObj.BindAt(sctx, creds, ref src, ref dst, false);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"bind a generated file over {path}: {err.Message()}", err);
            }
        }
        finally
        {
            tmp.DecRef(sctx);
        }
    }
}
