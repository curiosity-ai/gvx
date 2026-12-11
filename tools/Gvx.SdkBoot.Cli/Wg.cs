// The C# twin of oracle/gvxbootdriver/wg.go: -wg-peer PATH starts the
// oracle/wgpeer binary with fixed keys and writes the sandbox's WireGuard
// INI file.

using System.Diagnostics;
using X25519 = Gvx.Wireguard.Crypto.X25519;

internal static class WgPeer
{
    private static Process? s_proc;
    private static string? s_dir;

    // wgKey: byte i is seed+7i, clamped.
    private static byte[] Key(byte seed)
    {
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            k[i] = (byte)(seed + (i * 7));
        }
        k[0] &= 248;
        k[31] = (byte)((k[31] & 127) | 64);
        return k;
    }

    // startWGProc: starts the peer with the tunnel address and allowed
    // prefixes; returns its port and hex public key.
    private static (string Port, string Pub) StartProc(string peerBin, string address, string allowed)
    {
        byte[] sandboxPriv = Key(0x21);
        byte[] sandboxPub = new byte[32];
        X25519.ScalarBaseMult(sandboxPub, sandboxPriv);
        var psi = new ProcessStartInfo(peerBin)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string a in new[] { "-private", Convert.ToHexStringLower(Key(0x42)), "-peer-public", Convert.ToHexStringLower(sandboxPub), "-address", address, "-allowed", allowed })
        {
            psi.ArgumentList.Add(a);
        }
        Process p = Process.Start(psi) ?? throw new InvalidOperationException("wgpeer: start failed");
        s_proc = p;
        p.ErrorDataReceived += static (_, _) => { };
        p.BeginErrorReadLine();
        string line = p.StandardOutput.ReadLine() ?? throw new InvalidOperationException("wgpeer: EOF");
        string port = "", pub = "";
        foreach (string f in line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (f.StartsWith("port=", StringComparison.Ordinal))
            {
                port = f[5..];
            }
            else if (f.StartsWith("pub=", StringComparison.Ordinal))
            {
                pub = f[4..];
            }
        }
        if (port.Length == 0 || pub.Length != 64)
        {
            throw new InvalidOperationException($"wgpeer: bad ready line {line}");
        }
        return (port, pub);
    }

    /// <summary>Starts the peer; returns the INI path, or throws with the reason.</summary>
    public static string Start(string peerBin)
    {
        (string port, string pub) = StartProc(peerBin, "10.0.2.2/24", "10.0.2.15/32");
        byte[] sandboxPriv = Key(0x21);
        string dir = Directory.CreateTempSubdirectory("gvxboot-wg-").FullName;
        s_dir = dir;
        string ini = $"[Interface]\nPrivateKey = {Convert.ToBase64String(sandboxPriv)}\nAddress = 10.0.2.15/24\n\n[Peer]\nPublicKey = {Convert.ToBase64String(Convert.FromHexString(pub))}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 10.0.2.0/24\n";
        string path = Path.Combine(dir, "wg0.conf");
        File.WriteAllText(path, ini);
        return path;
    }

    /// <summary>
    /// Starts the peer of -wg-host-peer (tunnel address 10.0.3.2) and returns
    /// argv with $WGPORT and $WGPUB replaced (Go: startWGHostPeer).
    /// </summary>
    public static List<string> StartHost(string peerBin, IReadOnlyList<string> argv)
    {
        (string port, string pub) = StartProc(peerBin, "10.0.3.2/24", "10.0.3.1/32");
        return [.. argv.Select(a => a.Replace("$WGPORT", port, StringComparison.Ordinal).Replace("$WGPUB", pub, StringComparison.Ordinal))];
    }

    /// <summary>Stops the peer and removes the INI file; a no-op without a peer.</summary>
    public static void Stop()
    {
        if (s_proc is { } p)
        {
            s_proc = null;
            try
            {
                p.StandardInput.Close();
                p.WaitForExit(5000);
            }
            catch (InvalidOperationException)
            {
            }
        }
        if (s_dir is { } d)
        {
            s_dir = null;
            Directory.Delete(d, recursive: true);
        }
    }
}
