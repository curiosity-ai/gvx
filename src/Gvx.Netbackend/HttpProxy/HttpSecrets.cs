// HTTP egress proxy: host-side secrets for header injection. This is a
// C#-only feature with no Go source; see docs/port/http-proxy.md.
//
// A secret comes from a host environment variable or a host file. The
// sandbox reads every secret once, before the host lockdown, and keeps the
// bytes in host memory only: the guest never sees them, the policy reply
// of the control socket names only their sources, and audit records never
// carry header values.

using System.Text;
using Gvx.Errors;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>Where a secret comes from.</summary>
public sealed record HttpSecretSource(string Env, string File)
{
    /// <summary>A short description for error text: env:NAME or file:PATH.</summary>
    public override string ToString() => Env.Length != 0 ? "env:" + Env : "file:" + File;
}

/// <summary>Secret values by name, read before the host lockdown.</summary>
public sealed class HttpSecretStore
{
    /// <summary>The longest secret value.</summary>
    public const int MaxSecretBytes = 8 << 10;

    /// <summary>The most secrets a policy may define.</summary>
    public const int MaxSecrets = 64;

    private readonly Dictionary<string, (HttpSecretSource Source, byte[] Value)> _secrets = new(StringComparer.Ordinal);

    /// <summary>An empty store.</summary>
    public static readonly HttpSecretStore Empty = new();

    /// <summary>The number of secrets.</summary>
    public int Count => _secrets.Count;

    /// <summary>
    /// Reads every secret that sources names. getenv returns null for an
    /// unset variable; readFile returns at most limit bytes or throws.
    /// </summary>
    public static GoError? Load(IReadOnlyDictionary<string, HttpSecretSource> sources, Func<string, string?> getenv, Func<string, int, byte[]> readFile, out HttpSecretStore store)
    {
        store = new HttpSecretStore();
        foreach ((string name, HttpSecretSource src) in sources.OrderBy(static kv => kv.Key, StringComparer.Ordinal))
        {
            byte[] value;
            if (src.Env.Length != 0)
            {
                string? v = getenv(src.Env);
                if (v is null)
                {
                    return new GoError($"http policy: secret {GoText.Quote(name)}: host environment variable {GoText.Quote(src.Env)} is not set");
                }
                value = Encoding.UTF8.GetBytes(v);
            }
            else
            {
                try
                {
                    value = readFile(src.File, MaxSecretBytes + 2);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    return new GoError($"http policy: secret {GoText.Quote(name)}: read {src.File}: {e.Message}");
                }
                // A file usually ends with a newline that is not part of the secret.
                int n = value.Length;
                if (n > 0 && value[n - 1] == (byte)'\n')
                {
                    n--;
                    if (n > 0 && value[n - 1] == (byte)'\r')
                    {
                        n--;
                    }
                }
                value = value[..n];
            }
            if (value.Length == 0)
            {
                return new GoError($"http policy: secret {GoText.Quote(name)} from {src} is empty");
            }
            if (value.Length > MaxSecretBytes)
            {
                return new GoError($"http policy: secret {GoText.Quote(name)} from {src} is longer than {MaxSecretBytes} bytes");
            }
            if (!HttpSyntax.IsFieldValue(value))
            {
                return new GoError($"http policy: secret {GoText.Quote(name)} from {src} holds bytes that a header value cannot carry");
            }
            store._secrets[name] = (src, value);
        }
        return null;
    }

    /// <summary>Reads a host file of at most limit bytes (the default readFile of Load).</summary>
    public static byte[] ReadHostFile(string path, int limit)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
        byte[] buf = new byte[limit];
        int n = 0;
        while (n < limit)
        {
            int m = f.Read(buf, n, limit - n);
            if (m == 0)
            {
                break;
            }
            n += m;
        }
        return buf[..n];
    }

    /// <summary>Whether the store holds name with the same source.</summary>
    internal bool Has(string name, HttpSecretSource source) =>
        _secrets.TryGetValue(name, out var e) && e.Source == source;

    /// <summary>Whether the store holds name.</summary>
    internal bool Has(string name) => _secrets.ContainsKey(name);

    /// <summary>The value of name; the caller checked Has.</summary>
    internal byte[] Value(string name) => _secrets[name].Value;

    /// <summary>The secret bytes, for tests that check that values never leak.</summary>
    internal IEnumerable<byte[]> Values() => _secrets.Values.Select(static e => e.Value);
}
