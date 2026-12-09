// Port of pkg/oci/credentials.go.

using System.Diagnostics;
using System.Text;

namespace Gvx.Oci;

/// <summary>Credentials are the secrets for one registry.</summary>
public readonly record struct Credentials(string Username, string Password, string IdentityToken)
{
    public Credentials() : this("", "", "")
    {
    }

    internal bool IsZero => Username == "" && Password == "" && IdentityToken == "";
}

/// <summary>
/// HelperRunner starts "docker-credential-&lt;helper&gt;" with action and input on
/// standard input and returns the output. On failure it returns the output
/// read so far and the error. A HelperNotFoundException means the program is
/// not installed.
/// </summary>
public delegate (byte[] output, Exception? err) HelperRunner(string helper, string action, byte[] input, CancellationToken ct);

/// <summary>exec.ErrNotFound: the helper program is not installed.</summary>
public sealed class HelperNotFoundException(string message) : OciException(message)
{
}

/// <summary>
/// CredentialStore reads and writes Docker registry credentials. A
/// credHelpers entry wins, then credsStore, then the auths table.
/// </summary>
public sealed class CredentialStore
{
    /// <summary>DockerHubConfigKey.</summary>
    public const string DockerHubConfigKey = "https://index.docker.io/v1/";

    private const string IdentityTokenUser = "<token>";
    private const string ConfigFileName = "config.json";
    private static readonly TimeSpan HelperTimeout = TimeSpan.FromSeconds(30);
    private const int MaxHelperOutput = 1 << 20;

    /// <summary>The Docker config directory. Empty selects DOCKER_CONFIG, then ~/.docker.</summary>
    public string Dir { get; init; } = "";

    /// <summary>Starts credential helpers. Null starts real processes.</summary>
    public HelperRunner? Run { get; init; }

    private HelperRunner Runner => Run ?? ((h, a, i, ct) => ExecHelper(h, a, i, HelperTimeout, MaxHelperOutput, ct));

    private string ConfigPath()
    {
        string dir = Dir;
        if (dir == "")
        {
            dir = Environment.GetEnvironmentVariable("DOCKER_CONFIG") ?? "";
        }
        if (dir == "")
        {
            string home = OperatingSystem.IsWindows()
                ? Environment.GetEnvironmentVariable("USERPROFILE") ?? ""
                : Environment.GetEnvironmentVariable("HOME") ?? "";
            if (home == "")
            {
                throw new OciException("oci: cannot locate the Docker config directory: set DOCKER_CONFIG");
            }
            dir = Path.Join(home, ".docker");
        }
        return Path.Join(dir, ConfigFileName);
    }

    private sealed class AuthEntry
    {
        public string Auth = "", Username = "", Password = "", IdentityToken = "";
    }

    /// <summary>dockerConfig: the fields of config.json that lookup reads.</summary>
    private sealed class DockerConfig
    {
        public Dictionary<string, AuthEntry>? Auths;
        public string CredsStore = "";
        public Dictionary<string, string>? CredHelpers;

        public static DockerConfig Parse(byte[] raw)
        {
            JVal v = JVal.Parse(raw);
            var b = new JBind("dockerConfig");
            var c = new DockerConfig();
            if (v.Kind == JVal.K.Object)
            {
                JBind.Fields(v, ["auths", "credsStore", "credHelpers"], (i, f) =>
                {
                    switch (i)
                    {
                        case 0:
                            if (f.Kind == JVal.K.Null)
                            {
                                c.Auths = null;
                            }
                            else if (f.Kind != JVal.K.Object)
                            {
                                b.TypeError(f, "auths", "map[string]oci.authEntry");
                            }
                            else
                            {
                                c.Auths ??= new Dictionary<string, AuthEntry>(StringComparer.Ordinal);
                                foreach (KeyValuePair<string, JVal> kv in f.Members!)
                                {
                                    var e = c.Auths.TryGetValue(kv.Key, out AuthEntry? old) ? old : new AuthEntry();
                                    if (kv.Value.Kind == JVal.K.Object)
                                    {
                                        JBind.Fields(kv.Value, ["auth", "username", "password", "identitytoken"], (j, g) =>
                                        {
                                            string p = "auths." + (j switch { 0 => "auth", 1 => "username", 2 => "password", _ => "identitytoken" });
                                            switch (j)
                                            {
                                                case 0: e.Auth = b.Str(g, p, e.Auth); break;
                                                case 1: e.Username = b.Str(g, p, e.Username); break;
                                                case 2: e.Password = b.Str(g, p, e.Password); break;
                                                default: e.IdentityToken = b.Str(g, p, e.IdentityToken); break;
                                            }
                                        });
                                    }
                                    else if (kv.Value.Kind != JVal.K.Null)
                                    {
                                        b.TypeError(kv.Value, "auths", "oci.authEntry");
                                    }
                                    c.Auths[kv.Key] = e;
                                }
                            }
                            break;
                        case 1:
                            c.CredsStore = b.Str(f, "credsStore", c.CredsStore);
                            break;
                        default:
                            c.CredHelpers = b.StrMap(f, "credHelpers", c.CredHelpers);
                            break;
                    }
                });
            }
            else if (v.Kind != JVal.K.Null)
            {
                b.TypeError(v, "", "oci.dockerConfig");
            }
            b.Finish();
            return c;
        }

        public string HelperFor(GoUrl target)
        {
            if (CredHelpers is not null)
            {
                List<string> keys = MatchingKeys(CredHelpers.Keys, target);
                if (keys.Count > 0)
                {
                    return CredHelpers[keys[0]];
                }
            }
            return CredsStore;
        }

        public (Credentials, bool) AuthsCredentials(GoUrl target)
        {
            if (Auths is null)
            {
                return (new Credentials(), false);
            }
            foreach (string key in MatchingKeys(Auths.Keys, target))
            {
                AuthEntry e = Auths[key];
                if (e.Username != "" || e.Password != "")
                {
                    return (new Credentials(e.Username, e.Password, e.IdentityToken), true);
                }
                if (e.Auth != "")
                {
                    try
                    {
                        string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(e.Auth.Trim(Reference.GoSpace)));
                        int colon = decoded.IndexOf(':');
                        if (colon >= 0)
                        {
                            return (new Credentials(decoded[..colon], decoded[(colon + 1)..], e.IdentityToken), true);
                        }
                    }
                    catch (FormatException)
                    {
                    }
                }
                if (e.IdentityToken != "")
                {
                    return (new Credentials("", "", e.IdentityToken), true);
                }
            }
            return (new Credentials(), false);
        }
    }

    private (DockerConfig cfg, bool ok) ReadConfig()
    {
        string path;
        try
        {
            path = ConfigPath();
        }
        catch (OciException)
        {
            return (new DockerConfig(), false);
        }
        byte[] raw;
        try
        {
            raw = FileOps.ReadFileShared(path);
        }
        catch (IOException)
        {
            return (new DockerConfig(), false);
        }
        try
        {
            return (DockerConfig.Parse(raw), true);
        }
        catch (GoJsonException)
        {
            return (new DockerConfig(), false);
        }
    }

    /// <summary>configKeyHost: the canonical host of a docker config key.</summary>
    internal static string ConfigKeyHost(string key)
    {
        string k = key.Trim(Reference.GoSpace).ToLowerInvariant();
        if (k.Contains("://", StringComparison.Ordinal) && GoUrl.TryParse(k, out GoUrl u, out _) && u.Host != "")
        {
            return RegistryClient.CanonicalHost(u);
        }
        int slash = k.IndexOf('/');
        if (slash >= 0)
        {
            k = k[..slash];
        }
        return k.EndsWith(":443", StringComparison.Ordinal) ? k[..^4] : k;
    }

    /// <summary>configKeyMatches: whether a config key names the registry at target.</summary>
    internal static bool ConfigKeyMatches(string key, GoUrl target)
    {
        string keyHost = ConfigKeyHost(key);
        if (keyHost == RegistryClient.CanonicalHost(target))
        {
            return true;
        }
        string trimmed = keyHost.EndsWith(":443", StringComparison.Ordinal) ? keyHost[..^4] : keyHost;
        return RegistryClient.DockerHubHosts.Contains(target.Hostname().ToLowerInvariant()) && RegistryClient.DockerHubHosts.Contains(trimmed);
    }

    /// <summary>configKeyFor: the key under which credentials of target are kept.</summary>
    internal static string ConfigKeyFor(GoUrl target) =>
        RegistryClient.DockerHubHosts.Contains(target.Hostname().ToLowerInvariant()) ? DockerHubConfigKey : RegistryClient.CanonicalHost(target);

    /// <summary>matchingKeys: the canonical key first, then the other matches sorted.</summary>
    internal static List<string> MatchingKeys(IEnumerable<string> table, GoUrl target)
    {
        string canonical = ConfigKeyFor(target);
        var keys = new List<string>();
        bool hasCanonical = false;
        foreach (string key in table)
        {
            if (key == canonical)
            {
                hasCanonical = true;
            }
            else if (ConfigKeyMatches(key, target))
            {
                keys.Add(key);
            }
        }
        keys.Sort(StringComparer.Ordinal);
        if (hasCanonical)
        {
            keys.Insert(0, canonical);
        }
        return keys;
    }

    /// <summary>Lookup: the credentials for the registry at serverURL.</summary>
    public (Credentials cred, bool found) Lookup(string serverURL, CancellationToken ct = default)
    {
        if (!GoUrl.TryParse(serverURL, out GoUrl target, out _) || target.Host == "")
        {
            return (new Credentials(), false);
        }
        (DockerConfig cfg, bool ok) = ReadConfig();
        if (!ok)
        {
            return (new Credentials(), false);
        }
        string helper = cfg.HelperFor(target);
        if (helper != "")
        {
            (Credentials c, bool found) = HelperGet(helper, ConfigKeyFor(target), ct);
            if (found)
            {
                return (c, true);
            }
        }
        return cfg.AuthsCredentials(target);
    }

    private static bool IsNotFoundOutput(byte[] output) =>
        Encoding.UTF8.GetString(output).ToLowerInvariant().Contains("credentials not found", StringComparison.Ordinal);

    private (Credentials, bool) HelperGet(string helper, string key, CancellationToken ct)
    {
        (byte[] output, Exception? err) = Runner(helper, "get", Encoding.UTF8.GetBytes(key), ct);
        if (err is not null)
        {
            if (err is HelperNotFoundException || IsNotFoundOutput(output ?? []))
            {
                return (new Credentials(), false);
            }
            throw new OciException($"oci: credential helper {GoText.Quote(helper)} failed to get credentials for {key}: {err.Message}", err);
        }
        string user = "", secret = "";
        try
        {
            JVal v = JVal.Parse(output);
            var b = new JBind("helperReply");
            if (v.Kind == JVal.K.Object)
            {
                JBind.Fields(v, ["ServerURL", "Username", "Secret"], (i, f) =>
                {
                    switch (i)
                    {
                        case 0: b.Str(f, "ServerURL", ""); break;
                        case 1: user = b.Str(f, "Username", user); break;
                        default: secret = b.Str(f, "Secret", secret); break;
                    }
                });
            }
            else if (v.Kind != JVal.K.Null)
            {
                b.TypeError(v, "", "oci.helperReply");
            }
            b.Finish();
        }
        catch (GoJsonException)
        {
            throw new OciException($"oci: credential helper {GoText.Quote(helper)} returned invalid JSON for {key}");
        }
        if (user == IdentityTokenUser && secret != "")
        {
            return (new Credentials("", "", secret), true);
        }
        if (user == "" && secret == "")
        {
            return (new Credentials(), false);
        }
        return (new Credentials(user, secret, ""), true);
    }

    private static string HelperReplyJson(string serverURL, string user, string secret)
    {
        var w = new GoJsonWriter();
        w.BeginObject().Key("ServerURL").String(serverURL).Key("Username").String(user).Key("Secret").String(secret).EndObject();
        return Encoding.UTF8.GetString(w.Written);
    }

    /// <summary>Save: stores cred for the registry at serverURL.</summary>
    public void Save(string serverURL, Credentials cred, CancellationToken ct = default)
    {
        GoUrl target = ParseServerURL(serverURL);
        if (cred.IsZero)
        {
            throw new OciException("oci: no credentials to store");
        }
        string key = ConfigKeyFor(target);
        RawConfig file = ReadRawConfig();
        string helper = file.Typed.HelperFor(target);
        if (helper != "")
        {
            string user = cred.Username, secret = cred.Password;
            if (cred.IdentityToken != "")
            {
                (user, secret) = (IdentityTokenUser, cred.IdentityToken);
            }
            (byte[] output, Exception? err) = Runner(helper, "store", Encoding.UTF8.GetBytes(HelperReplyJson(key, user, secret)), ct);
            if (err is not null)
            {
                throw new OciException($"oci: credential helper {GoText.Quote(helper)} failed to store credentials for {key}: {err.Message}{OutputSuffix(output)}", err);
            }
            return;
        }
        SortedDictionary<string, byte[]> entry = file.Entry(key);
        foreach (string field in (string[])["auth", "username", "password", "identitytoken"])
        {
            entry.Remove(field);
        }
        if (cred.IdentityToken != "" && cred.Username == "" && cred.Password == "")
        {
            entry["identitytoken"] = JsonString(cred.IdentityToken);
        }
        else
        {
            entry["auth"] = JsonString(Convert.ToBase64String(Encoding.UTF8.GetBytes(cred.Username + ":" + cred.Password)));
        }
        file.SetEntry(key, entry);
        file.Write();
    }

    /// <summary>Erase: removes the credentials of the registry; reports whether any existed.</summary>
    public bool Erase(string serverURL, CancellationToken ct = default)
    {
        GoUrl target = ParseServerURL(serverURL);
        string key = ConfigKeyFor(target);
        RawConfig file = ReadRawConfig();
        bool found = false;
        string helper = file.Typed.HelperFor(target);
        if (helper != "")
        {
            (_, bool ok) = HelperGet(helper, key, ct);
            if (ok)
            {
                found = true;
                (byte[] output, Exception? err) = Runner(helper, "erase", Encoding.UTF8.GetBytes(key), ct);
                if (err is not null && !IsNotFoundOutput(output ?? []))
                {
                    throw new OciException($"oci: credential helper {GoText.Quote(helper)} failed to erase credentials for {key}: {err.Message}{OutputSuffix(output)}", err);
                }
            }
        }
        if (file.RemoveAuths(target))
        {
            found = true;
            file.Write();
        }
        return found;
    }

    private static string OutputSuffix(byte[]? output)
    {
        string text = Encoding.UTF8.GetString(output ?? []).Trim(Reference.GoSpace);
        if (text == "")
        {
            return "";
        }
        if (Encoding.UTF8.GetByteCount(text) > 256)
        {
            text = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(text), 0, 256);
        }
        return ": " + text;
    }

    private static GoUrl ParseServerURL(string serverURL)
    {
        if (!GoUrl.TryParse(serverURL, out GoUrl target, out _) || target.Host == "")
        {
            throw new OciException($"oci: {GoText.Quote(serverURL)} is not a registry URL");
        }
        return target;
    }

    private static byte[] JsonString(string s)
    {
        var w = new GoJsonWriter();
        w.String(s);
        return w.ToArray();
    }

    /// <summary>rawConfig: config.json with every unknown field kept as raw JSON.</summary>
    private sealed class RawConfig
    {
        public string Path = "";
        public SortedDictionary<string, byte[]> Fields = new(StringComparer.Ordinal);
        public DockerConfig Typed = new();

        private static SortedDictionary<string, byte[]> RawObject(byte[] raw)
        {
            var m = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
            JVal v = JVal.Parse(raw);
            if (v.Kind == JVal.K.Null)
            {
                return m;
            }
            if (v.Kind != JVal.K.Object)
            {
                throw new GoJsonException($"json: cannot unmarshal {v.KindName} into Go value of type map[string]json.RawMessage");
            }
            foreach (KeyValuePair<string, JVal> kv in v.Members!)
            {
                m[kv.Key] = kv.Value.Raw.ToArray();
            }
            return m;
        }

        public static RawConfig Read(string path)
        {
            var cfg = new RawConfig { Path = path };
            byte[] raw;
            try
            {
                raw = FileOps.ReadFileShared(path);
            }
            catch (IOException e) when (OciErrors.IsNotExist(e))
            {
                return cfg;
            }
            catch (IOException e)
            {
                throw new OciException($"oci: read {path}: {e.Message}", e);
            }
            if (raw.AsSpan().Trim(" \t\r\n\v\f"u8).IsEmpty)
            {
                return cfg;
            }
            try
            {
                cfg.Fields = RawObject(raw);
            }
            catch (GoJsonException e)
            {
                throw new OciException($"oci: {path} is not a JSON object: {e.Message}", e);
            }
            try
            {
                cfg.Typed = DockerConfig.Parse(raw);
            }
            catch (GoJsonException e)
            {
                throw new OciException($"oci: parse {path}: {e.Message}", e);
            }
            return cfg;
        }

        private SortedDictionary<string, byte[]> Auths()
        {
            if (Fields.TryGetValue("auths", out byte[]? raw) && !raw.AsSpan().Trim(" \t\r\n"u8).SequenceEqual("null"u8))
            {
                try
                {
                    return RawObject(raw);
                }
                catch (GoJsonException e)
                {
                    throw new OciException($"oci: the auths field of {Path} is not an object: {e.Message}", e);
                }
            }
            return new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
        }

        public SortedDictionary<string, byte[]> Entry(string key)
        {
            SortedDictionary<string, byte[]> auths = Auths();
            if (auths.TryGetValue(key, out byte[]? raw) && !raw.AsSpan().Trim(" \t\r\n"u8).SequenceEqual("null"u8))
            {
                try
                {
                    return RawObject(raw);
                }
                catch (GoJsonException e)
                {
                    throw new OciException($"oci: the auths entry {GoText.Quote(key)} of {Path} is not an object: {e.Message}", e);
                }
            }
            return new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
        }

        private static byte[] Marshal(SortedDictionary<string, byte[]> m)
        {
            var w = new GoJsonWriter();
            w.BeginObject();
            foreach (KeyValuePair<string, byte[]> kv in m)
            {
                w.Key(kv.Key).Raw(kv.Value);
            }
            w.EndObject();
            return w.ToArray();
        }

        public void SetEntry(string key, SortedDictionary<string, byte[]> entry)
        {
            SortedDictionary<string, byte[]> auths = Auths();
            auths[key] = Marshal(entry);
            Fields["auths"] = Marshal(auths);
        }

        public bool RemoveAuths(GoUrl target)
        {
            SortedDictionary<string, byte[]> auths = Auths();
            bool removed = false;
            foreach (string key in auths.Keys.ToList())
            {
                if (ConfigKeyMatches(key, target))
                {
                    auths.Remove(key);
                    removed = true;
                }
            }
            if (removed)
            {
                Fields["auths"] = Marshal(auths);
            }
            return removed;
        }

        public void Write()
        {
            byte[] raw = GoJsonWriter.Indent(Marshal(Fields), "\t");
            string path = Path;
            try
            {
                FileSystemInfo? target = new FileInfo(path).ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                {
                    path = target.FullName;
                }
            }
            catch (IOException)
            {
            }
            string dir = System.IO.Path.GetDirectoryName(path) ?? ".";
            try
            {
                FileOps.MkdirAll(dir, 0x1C0 /* 0700 */);
            }
            catch (IOException e)
            {
                throw new OciException($"oci: create {dir}: {e.Message}", e);
            }
            FileOps.WriteFileAtomic(dir, System.IO.Path.GetFileName(path), [.. raw, (byte)'\n']);
        }
    }

    private RawConfig ReadRawConfig() => RawConfig.Read(ConfigPath());

    /// <summary>execHelperWithLimits: runs a real helper with a timeout and an output cap.</summary>
    internal static (byte[] output, Exception? err) ExecHelper(string helper, string action, byte[] input, TimeSpan timeout, int maxOutput, CancellationToken ct)
    {
        if (helper == "" || helper.AsSpan().IndexOfAny("/\\:") >= 0 || helper.StartsWith('.'))
        {
            return ([], new OciException($"oci: {GoText.Quote(helper)} is not a valid credential helper name"));
        }
        string program = "docker-credential-" + helper;
        var psi = new ProcessStartInfo(program, [action])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = false,
            UseShellExecute = false,
        };
        Process p;
        try
        {
            p = Process.Start(psi) ?? throw new HelperNotFoundException($"exec: {GoText.Quote(program)}: executable file not found in $PATH");
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return ([], new HelperNotFoundException($"oci: credential helper {GoText.Quote(helper)}: exec: {GoText.Quote(program)}: executable file not found in $PATH"));
        }
        using (p)
        {
            try
            {
                p.StandardInput.BaseStream.Write(input);
                p.StandardInput.Close();
            }
            catch (IOException)
            {
            }
            var buf = new MemoryStream();
            bool over = false;
            var reader = Task.Run(() =>
            {
                byte[] chunk = new byte[8192];
                int n;
                while ((n = p.StandardOutput.BaseStream.Read(chunk, 0, chunk.Length)) > 0)
                {
                    int room = maxOutput - (int)buf.Length;
                    if (n <= room)
                    {
                        buf.Write(chunk, 0, n);
                        continue;
                    }
                    if (room > 0)
                    {
                        buf.Write(chunk, 0, room);
                    }
                    if (!over)
                    {
                        over = true;
                        try
                        {
                            p.Kill(entireProcessTree: true);
                        }
                        catch (InvalidOperationException)
                        {
                        }
                    }
                }
            });
            bool exited = p.WaitForExit((int)timeout.TotalMilliseconds);
            bool timedOut = false;
            if (!exited || ct.IsCancellationRequested)
            {
                timedOut = !exited;
                try
                {
                    p.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }
                p.WaitForExit();
            }
            reader.Wait(TimeSpan.FromSeconds(1));
            if (over)
            {
                return ([], new OciException($"oci: credential helper {GoText.Quote(helper)} wrote more than {maxOutput} bytes"));
            }
            if (timedOut)
            {
                return (buf.ToArray(), new OciException($"oci: credential helper {GoText.Quote(helper)} ran longer than {new Gvx.Time.Duration(timeout.Ticks * 100)}"));
            }
            if (p.ExitCode != 0)
            {
                return (buf.ToArray(), new OciException($"oci: credential helper {GoText.Quote(helper)}: exit status {p.ExitCode}"));
            }
            return (buf.ToArray(), null);
        }
    }

    /// <summary>RegistryBaseURL: the endpoint of the registry a user names in login and logout.</summary>
    public static string RegistryBaseURL(string server)
    {
        server = server.Trim(Reference.GoSpace);
        if (server == "")
        {
            return Pull.DefaultRegistryBaseURL;
        }
        if (server.Contains("://", StringComparison.Ordinal))
        {
            if (!GoUrl.TryParse(server, out GoUrl u, out _) || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"))
            {
                throw new OciException($"oci: {GoText.Quote(server)} is not an http or https registry URL");
            }
            if (RegistryClient.DockerHubHosts.Contains(u.Hostname().ToLowerInvariant()))
            {
                return Pull.DefaultRegistryBaseURL;
            }
            return u.Scheme + "://" + u.Host.ToLowerInvariant();
        }
        int slash = server.IndexOf('/');
        string host = (slash < 0 ? server : server[..slash]).ToLowerInvariant();
        OciException? err = Reference.ValidateRegistryHost(host);
        if (err is not null)
        {
            throw new OciException("oci: " + err.Message, err);
        }
        if (RegistryClient.DockerHubHosts.Contains(host))
        {
            return Pull.DefaultRegistryBaseURL;
        }
        return new Reference(host, "", "", "").BaseURL();
    }

    /// <summary>RegistryConfigKey: the config.json key of a registry.</summary>
    public static string RegistryConfigKey(string server)
    {
        string bas = RegistryBaseURL(server);
        GoUrl u;
        try
        {
            u = GoUrl.Parse(bas);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse registry URL {GoText.Quote(bas)}: {e.Message}", e);
        }
        return ConfigKeyFor(u);
    }

    /// <summary>
    /// Login proves cred to the registry and then stores it. A refusal wraps
    /// ErrLoginRejected. A null handler selects the default transport.
    /// </summary>
    public static void Login(CredentialStore store, HttpMessageHandler? client, string server, Credentials cred, CancellationToken ct = default)
    {
        if (cred.IsZero)
        {
            throw new OciException("oci: login needs a user name and a password");
        }
        string baseURL = RegistryBaseURL(server);
        using var rc = new RegistryClient(client, baseURL, "", Limits.Default(), null) { Fixed = cred };
        string ping = rc.BaseUrl.ToString().TrimEnd('/') + "/v2/";
        GoResponse resp;
        try
        {
            resp = rc.Do("GET", ping, "", ct);
        }
        catch (OciException e)
        {
            if (OciErrors.AsStatus(e) is { StatusCode: 401 })
            {
                throw OciErrors.Wrap($"oci: the registry rejected the credentials: {rc.BaseUrl.Host}", OciErrors.ErrLoginRejected);
            }
            throw new OciException($"oci: log in to {rc.BaseUrl.Host}: {e.Message}", e);
        }
        int status = resp.StatusCode;
        resp.Dispose();
        if (status is 401 or 403)
        {
            throw OciErrors.Wrap($"oci: the registry rejected the credentials: {rc.BaseUrl.Host} answered HTTP {status}", OciErrors.ErrLoginRejected);
        }
        if (status != 200)
        {
            throw new StatusException(ping, status);
        }
        store.Save(baseURL, cred, ct);
    }

    /// <summary>Logout removes the stored credentials; reports whether any existed.</summary>
    public static bool Logout(CredentialStore store, string server, CancellationToken ct = default) =>
        store.Erase(RegistryBaseURL(server), ct);
}
