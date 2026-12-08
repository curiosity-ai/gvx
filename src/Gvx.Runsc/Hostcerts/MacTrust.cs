// Port of pkg/gvx/hostcerts/macostrust.go. The macOS trust settings come
// from `security trust-settings-export`, one property list per domain. The
// list maps the SHA-1 fingerprint of a certificate to its trust settings.
// This file has no platform guard, so every host tests it.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using Gvx.Runsc;

namespace Gvx.Hostcerts;

/// <summary>One entry of the trustSettings array of a certificate.</summary>
internal readonly record struct TrustSetting(string PolicyName, byte[] PolicyOID, bool Restricted, long Result)
{
    /// <summary>DER content of the SSL server policy object identifier, 1.2.840.113635.100.1.3.</summary>
    private static ReadOnlySpan<byte> SslServerOID => [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x01, 0x03];

    /// <summary>Reports whether the entry covers the SSL server policy for every application and host name.</summary>
    public bool AppliesToSSL()
    {
        if (Restricted)
        {
            return false;
        }
        if (PolicyName.Length == 0 && PolicyOID.Length == 0)
        {
            return true;
        }
        if (PolicyName.Length != 0)
        {
            return PolicyName == "sslServer";
        }
        return PolicyOID.AsSpan().SequenceEqual(SslServerOID);
    }
}

/// <summary>The trust settings of one certificate in one domain.</summary>
internal sealed class TrustEntry
{
    public List<TrustSetting> Settings { get; } = [];
}

/// <summary>Maps an upper-case SHA-1 fingerprint to the entry of that certificate.</summary>
internal sealed class TrustList : Dictionary<string, TrustEntry>
{
    public TrustList()
        : base(StringComparer.Ordinal)
    {
    }
}

internal sealed class PlistException(string message) : Exception(message);

internal static class MacTrust
{
    private const long ResultTrustRoot = 1;
    private const long ResultTrustAsRoot = 2;
    private const long ResultDeny = 3;

    private enum Verdict
    {
        Undecided,
        Accepted,
        Denied,
    }

    /// <summary>
    /// Applies the settings to the SSL server policy. An entry without
    /// settings trusts the certificate for every policy. TrustRoot is valid
    /// for a self-signed certificate only.
    /// </summary>
    private static Verdict VerdictOf(TrustEntry e, bool selfSigned)
    {
        if (e.Settings.Count == 0)
        {
            return selfSigned ? Verdict.Accepted : Verdict.Undecided;
        }
        foreach (TrustSetting s in e.Settings)
        {
            if (!s.AppliesToSSL())
            {
                continue;
            }
            // Go switches on int(result).
            switch ((long)(int)s.Result)
            {
                case ResultDeny:
                    return Verdict.Denied;
                case ResultTrustRoot:
                    if (selfSigned)
                    {
                        return Verdict.Accepted;
                    }
                    break;
                case ResultTrustAsRoot:
                    return Verdict.Accepted;
            }
        }
        return Verdict.Undecided;
    }

    /// <summary>
    /// Reports whether the lists, in order user, admin, system, trust der for
    /// TLS servers. The first list that decides wins.
    /// </summary>
    public static bool TrustedForSSL(IEnumerable<TrustList?> lists, byte[] der)
    {
        bool selfSigned;
        try
        {
            using X509Certificate2 c = X509CertificateLoader.LoadCertificate(der);
            selfSigned = c.IssuerName.RawData.AsSpan().SequenceEqual(c.SubjectName.RawData);
        }
        catch (CryptographicException)
        {
            return false;
        }
        string key = Convert.ToHexString(SHA1.HashData(der));
        foreach (TrustList? list in lists)
        {
            if (list is null || !list.TryGetValue(key, out TrustEntry? entry))
            {
                continue;
            }
            switch (VerdictOf(entry, selfSigned))
            {
                case Verdict.Accepted:
                    return true;
                case Verdict.Denied:
                    return false;
            }
        }
        return false;
    }

    /// <summary>Parses the property list of `security trust-settings-export`; err is Go's error text.</summary>
    public static TrustList? ParseTrustList(ReadOnlySpan<byte> data, out string? err)
    {
        err = null;
        object? root;
        try
        {
            root = new PlistParser(data).Parse();
        }
        catch (PlistException e)
        {
            err = e.Message;
            return null;
        }
        if (root is not Dictionary<string, object?> top)
        {
            err = "hostcerts: the trust settings list is not a dictionary";
            return null;
        }
        if (!top.TryGetValue("trustList", out object? te) || te is not Dictionary<string, object?> entries)
        {
            err = "hostcerts: the trust settings list has no trustList dictionary";
            return null;
        }
        var list = new TrustList();
        foreach ((string fingerprint, object? raw) in entries)
        {
            if (raw is not Dictionary<string, object?> dict)
            {
                err = $"hostcerts: the trust settings of {fingerprint} are not a dictionary";
                return null;
            }
            var entry = new TrustEntry();
            if (dict.TryGetValue("trustSettings", out object? a) && a is List<object?> array)
            {
                foreach (object? item in array)
                {
                    if (item is not Dictionary<string, object?> setting)
                    {
                        err = $"hostcerts: a trust setting of {fingerprint} is not a dictionary";
                        return null;
                    }
                    entry.Settings.Add(SettingOf(setting));
                }
            }
            list[fingerprint.ToUpperInvariant()] = entry;
        }
        return list;
    }

    private static TrustSetting SettingOf(Dictionary<string, object?> dict)
    {
        string name = dict.GetValueOrDefault("kSecTrustSettingsPolicyName") as string ?? "";
        byte[] oid = dict.GetValueOrDefault("kSecTrustSettingsPolicy") as byte[] ?? [];
        long result = dict.GetValueOrDefault("kSecTrustSettingsResult") is long v ? v : ResultTrustRoot;
        bool restricted = dict.ContainsKey("kSecTrustSettingsApplication") || dict.ContainsKey("kSecTrustSettingsPolicyString");
        return new TrustSetting(name, oid, restricted, result);
    }

    /// <summary>
    /// Parses an XML property list into dictionaries, lists, strings, longs,
    /// byte arrays, and bools, as Go's token loop over encoding/xml does. A
    /// date and a real number stay strings.
    /// </summary>
    private sealed class PlistParser
    {
        private const string Prefix = "hostcerts: parse the property list: ";

        private enum Kind
        {
            Other,
            Start,
            End,
            Text,
        }

        private readonly XmlReader _r;
        private bool _pendingEnd;

        public PlistParser(ReadOnlySpan<byte> data)
        {
            var settings = new XmlReaderSettings
            {
                ConformanceLevel = ConformanceLevel.Auto,
                DtdProcessing = DtdProcessing.Ignore,
                XmlResolver = null,
                IgnoreWhitespace = false,
            };
            _r = XmlReader.Create(new MemoryStream(data.ToArray()), settings);
        }

        private Kind Next(out string name, out string text)
        {
            name = "";
            text = "";
            if (_pendingEnd)
            {
                _pendingEnd = false;
                return Kind.End;
            }
            try
            {
                if (!_r.Read())
                {
                    throw new PlistException(Prefix + "EOF");
                }
            }
            catch (XmlException e)
            {
                throw new PlistException(Prefix + "XML syntax error: " + e.Message);
            }
            switch (_r.NodeType)
            {
                case XmlNodeType.Element:
                    name = _r.LocalName;
                    _pendingEnd = _r.IsEmptyElement;
                    return Kind.Start;
                case XmlNodeType.EndElement:
                    return Kind.End;
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    text = _r.Value;
                    return Kind.Text;
                default:
                    return Kind.Other;
            }
        }

        public object? Parse()
        {
            while (true)
            {
                if (Next(out string name, out _) == Kind.Start && name == "plist")
                {
                    return Child();
                }
            }
        }

        private object? Child()
        {
            while (true)
            {
                switch (Next(out string name, out _))
                {
                    case Kind.Start:
                        return Value(name);
                    case Kind.End:
                        throw new PlistException("hostcerts: the property list has no value");
                }
            }
        }

        private object? Value(string element)
        {
            switch (element)
            {
                case "dict":
                {
                    var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
                    string key = "";
                    while (true)
                    {
                        switch (Next(out string name, out _))
                        {
                            case Kind.Start when name == "key":
                                key = ElementText();
                                break;
                            case Kind.Start:
                                dict[key] = Value(name);
                                break;
                            case Kind.End:
                                return dict;
                        }
                    }
                }
                case "array":
                {
                    var array = new List<object?>();
                    while (true)
                    {
                        switch (Next(out string name, out _))
                        {
                            case Kind.Start:
                                array.Add(Value(name));
                                break;
                            case Kind.End:
                                return array;
                        }
                    }
                }
                case "true":
                case "false":
                    ElementText();
                    return element == "true";
            }
            string text = ElementText();
            switch (element)
            {
                case "integer":
                    try
                    {
                        return GoStrconv.ParseInt(text.Trim(), 10);
                    }
                    catch (GoNumError e)
                    {
                        throw new PlistException(Prefix + e.Message);
                    }
                case "data":
                    var sb = new StringBuilder(text.Length);
                    foreach (char c in text)
                    {
                        if (!char.IsWhiteSpace(c))
                        {
                            sb.Append(c);
                        }
                    }
                    if (!GoBase64.TryDecodeStd(Encoding.UTF8.GetBytes(sb.ToString()), out byte[] raw, out long offset))
                    {
                        throw new PlistException(Prefix + $"illegal base64 data at input byte {offset}");
                    }
                    return raw;
            }
            return text;
        }

        /// <summary>The character data directly inside the current element; nested elements are skipped.</summary>
        private string ElementText()
        {
            var sb = new StringBuilder();
            int depth = 0;
            while (true)
            {
                switch (Next(out _, out string text))
                {
                    case Kind.Start:
                        depth++;
                        break;
                    case Kind.End:
                        if (depth == 0)
                        {
                            return sb.ToString();
                        }
                        depth--;
                        break;
                    case Kind.Text when depth == 0:
                        sb.Append(text);
                        break;
                }
            }
        }
    }
}
