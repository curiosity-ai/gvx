// Port of checkNftables (runsc/sandbox/network.go) and writeNATBlob
// (runsc/sandbox/network_unsafe.go): the host NAT table that
// --reproduce-nat and --reproduce-nftables pass to the sandbox.

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    private const string EmptyNatRules = "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n";

    /// <summary>
    /// checkNftables: the legacy NAT table, after copying the nftables NAT
    /// rules into it when only those exist. It returns null when both tables
    /// are empty.
    /// </summary>
    internal static GoFile? CheckNftables()
    {
        // iptables (not iptables-save) tests table emptiness predictably:
        // no counters and no comments.
        (byte[]? legacy, string? lerr) = CommandOutput("iptables-legacy", ["-t", "nat", "-S"], null);
        if (lerr is not null || System.Text.Encoding.UTF8.GetString(legacy!) != EmptyNatRules)
        {
            return WriteNATBlob();
        }
        (byte[]? nft, string? nerr) = CommandOutput("iptables-nft", ["-t", "nat", "-S"], null);
        if (nerr is not null || System.Text.Encoding.UTF8.GetString(nft!) == EmptyNatRules)
        {
            return null;
        }
        // Get the current (empty) legacy rules.
        (byte[]? currLegacy, string? cerr) = CommandOutput("iptables-legacy-save", ["-t", "nat"], null);
        if (cerr is not null)
        {
            throw new RunscException($"failed to save existing rules with error ({cerr}) and output: {System.Text.Encoding.UTF8.GetString(currLegacy ?? [])}");
        }
        try
        {
            (byte[]? nftOut, string? serr) = CommandOutput("iptables-nft-save", ["-t", "nat"], null);
            if (serr is not null)
            {
                throw new RunscException($"failed to run iptables-nft-save: {serr}");
            }
            (byte[]? out1, string? rerr) = CommandOutput("iptables-legacy-restore", [], nftOut, combined: true);
            if (rerr is not null)
            {
                throw new RunscException($"failed to restore iptables error ({rerr}) with output: {System.Text.Encoding.UTF8.GetString(out1 ?? [])}");
            }
            return WriteNATBlob();
        }
        finally
        {
            // Restore the empty legacy rules.
            (byte[]? out2, string? rerr) = CommandOutput("iptables-legacy-restore", [], currLegacy, combined: true);
            if (rerr is not null)
            {
                Log.Warningf($"failed to restore iptables error ({rerr}) with output: {System.Text.Encoding.UTF8.GetString(out2 ?? [])}");
            }
        }
    }

    // Runs name with args as Go's exec.Command(...).Output() does, or
    // CombinedOutput when combined is set. The error is Go's text of the
    // failure, or null.
    private static (byte[]? Output, string? Error) CommandOutput(string name, string[] args, byte[]? stdin, bool combined = false)
    {
        var psi = new ProcessStartInfo(name)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
        };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        Process p;
        try
        {
            p = Process.Start(psi)!;
        }
        catch (Win32Exception)
        {
            return (null, $"exec: \"{name}\": executable file not found in $PATH");
        }
        using (p)
        {
            var output = new MemoryStream();
            Stream errStream = combined ? output : Stream.Null;
            object sync = new();
            Task outTask = CopyLocked(p.StandardOutput.BaseStream, output, sync);
            Task errTask = CopyLocked(p.StandardError.BaseStream, errStream, sync);
            if (stdin is not null)
            {
                try
                {
                    p.StandardInput.BaseStream.Write(stdin);
                }
                catch (IOException)
                {
                }
                p.StandardInput.Close();
            }
            p.WaitForExit();
            Task.WaitAll(outTask, errTask);
            byte[] bytes = output.ToArray();
            return p.ExitCode == 0 ? (bytes, null) : (bytes, $"exit status {p.ExitCode}");
        }
    }

    private static async Task CopyLocked(Stream from, Stream to, object sync)
    {
        byte[] buf = new byte[4096];
        int n;
        while ((n = await from.ReadAsync(buf).ConfigureAwait(false)) > 0)
        {
            lock (sync)
            {
                to.Write(buf, 0, n);
            }
        }
    }

    /// <summary>
    /// writeNATBlob: reads the host's iptables NAT table and writes it, as an
    /// IPTReplace header followed by the entries, into a pipe whose read end
    /// it returns.
    /// </summary>
    internal static GoFile WriteNATBlob()
    {
        byte[] blob = NATBlob();
        int pr = Posix.Pipe2(LinuxAbi.O_CLOEXEC, out int r, out int w);
        if (pr < 0)
        {
            throw new RunscException($"failed to create iptables blob pipe: pipe2: {Gvx.Host.HostErrno.FromResult(pr).HostMessage()}");
        }
        try
        {
            long n = Posix.Write(w, blob);
            if (n != blob.Length)
            {
                Posix.Close(r);
                string err = n < 0 ? Gvx.Host.HostErrno.FromResult(n).HostMessage() : "<nil>";
                throw new RunscException($"failed to write iptables blob: wrote {(n < 0 ? 0 : n)} bytes ({blob.Length} expected) and got error: {err}");
            }
        }
        finally
        {
            Posix.Close(w);
        }
        return new GoFile(r, $"|0", FileAccess.Read);
    }

    /// <summary>The NAT table blob of writeNATBlob.</summary>
    internal static byte[] NATBlob()
    {
        int sock = Posix.Socket(2 /* AF_INET */, 3 /* SOCK_RAW */, 1 /* IPPROTO_ICMP */);
        if (sock < 0)
        {
            throw new RunscException($"failed to open socket for iptables: {Gvx.Host.HostErrno.FromResult(sock).HostMessage()}");
        }
        try
        {
            var natName = default(Array32<byte>);
            "nat"u8.CopyTo(natName);
            var info = new IPTGetinfo { Name = natName };
            Span<byte> infoBuf = MemoryMarshal.AsBytes(new Span<IPTGetinfo>(ref info));
            if (Posix.Getsockopt(sock, 0 /* SOL_IP */, LinuxAbi.IPT_SO_GET_INFO, infoBuf, out _) < 0)
            {
                // Go formats the socket error, which is nil here.
                throw new RunscException("failed to call IPT_SO_GET_INFO: <nil>");
            }
            int entriesHdr = Marshal.SizeOf<IPTGetEntries>();
            var entries = new IPTGetEntries { Name = natName, Size = info.Size };
            byte[] entriesBuf = new byte[entriesHdr + (int)info.Size];
            MemoryMarshal.Write(entriesBuf, in entries);
            int r = Posix.Getsockopt(sock, 0 /* SOL_IP */, LinuxAbi.IPT_SO_GET_ENTRIES, entriesBuf, out _);
            if (r < 0)
            {
                throw new RunscException($"failed to call IPT_SO_GET_ENTRIES: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            var replace = new IPTReplace
            {
                Name = natName,
                ValidHooks = info.ValidHooks,
                NumEntries = info.NumEntries,
                Size = info.Size,
                HookEntry = info.HookEntry,
                Underflow = info.Underflow,
            };
            int replaceHdr = Marshal.SizeOf<IPTReplace>();
            byte[] blob = new byte[replaceHdr + (int)info.Size];
            MemoryMarshal.Write(blob, in replace);
            entriesBuf.AsSpan(entriesHdr).CopyTo(blob.AsSpan(replaceHdr));
            return blob;
        }
        finally
        {
            Posix.Close(sock);
        }
    }
}
