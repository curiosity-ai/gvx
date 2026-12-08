// Differential tests for pkg/devutil (oracle/devutil_golden_test.go).

using System.Globalization;
using Gvx.Devutil;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Unet;
using DevutilPkg = Gvx.Devutil.Devutil;

namespace Gvx.Tests;

/// <summary>
/// Replays the Go devutil client and gofer conversations against the C#
/// client: a peer thread checks every request frame byte for byte and
/// answers with the recorded response. In the host scenario the mount
/// response carries a directory FD of a tree like the oracle's.
/// </summary>
public class DevutilGoldenTests
{
    private sealed record Exchange(byte[] Req, int NumFDs, byte[] Resp);

    private sealed class Scenario
    {
        public string Name = "";
        public readonly List<Exchange> Exchanges = [];
        public readonly List<string> Results = [];
    }

    private static List<Scenario> Load()
    {
        var all = new List<Scenario>();
        byte[]? req = null;
        foreach (string line in Golden.Lines("devutil", "conversation.txt"))
        {
            string[] f = line.Split(' ', 3);
            switch (f[0])
            {
                case "scenario":
                    all.Add(new Scenario { Name = f[1] });
                    break;
                case "req":
                    req = Convert.FromHexString(f[1]);
                    break;
                case "resp":
                    all[^1].Exchanges.Add(new Exchange(req!, int.Parse(f[1], CultureInfo.InvariantCulture), Convert.FromHexString(f[2])));
                    break;
                default:
                    all[^1].Results.Add(line[4..]);
                    break;
            }
        }
        return all;
    }

    private static string ErrText(Errno e) => e == Errno.NOERRNO ? "ok" : $"errno_{(int)e}";

    private static string B(bool b) => b ? "true" : "false";

    // Builds the tree of devutilTree in the oracle.
    private static void MakeTree(string root)
    {
        (string Name, string Data)[] files =
        [
            ("null", ""), ("zero", "0"), ("dri/card0", "card"), ("dri/renderD128", "render"),
            ("net/tun", "tun"), ("nvidia-caps/nvidia-cap1", "cap"),
        ];
        foreach ((string name, string data) in files)
        {
            string p = Path.Combine(root, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, data);
        }
        File.CreateSymbolicLink(Path.Combine(root, "ptmx"), "pts/ptmx");
    }

    private static string? Replay(Socket peer, List<Exchange> exchanges, string root)
    {
        string? mismatch = null;
        foreach (Exchange x in exchanges)
        {
            var hdr = new byte[8];
            if (SockCommunicator.ReadFrom(peer, hdr, 0, out _) != Errno.NOERRNO)
            {
                return mismatch ?? "client closed early";
            }
            var msg = new byte[8 + BitConverter.ToUInt32(hdr)];
            hdr.CopyTo(msg, 0);
            if (msg.Length > 8)
            {
                SockCommunicator.ReadFrom(peer, msg.AsSpan(8), 0, out _);
            }
            if (!msg.AsSpan().SequenceEqual(x.Req))
            {
                mismatch ??= $"request differs:\n go {Convert.ToHexStringLower(x.Req)}\n cs {Convert.ToHexStringLower(msg)}";
            }
            bool mount = BitConverter.ToUInt16(x.Resp, 4) == (ushort)MID.Mount;
            var fds = new int[x.NumFDs];
            for (int i = 0; i < fds.Length; i++)
            {
                fds[i] = mount
                    ? Posix.Open(System.Text.Encoding.UTF8.GetBytes(root), 0x10000 /* O_DIRECTORY */, 0)
                    : Posix.Open("/dev/null"u8, 2, 0);
            }
            SockCommunicator.WriteTo(peer, x.Resp, fds);
            foreach (int fd in fds)
            {
                Posix.Close(fd);
            }
        }
        // Wait for the client to hang up.
        SockCommunicator.ReadFrom(peer, new byte[1], 0, out _);
        peer.Close();
        return mismatch;
    }

    [Fact]
    public void ClientMatchesGoConversation()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the gofer protocol passes host FDs over Unix sockets");
        string root = Directory.CreateTempSubdirectory("devutil").FullName;
        try
        {
            MakeTree(root);
            IContext ctx = Context.Background();
            foreach (Scenario sc in Load())
            {
                Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out Socket? clientSock, out Socket? peer));
                string? mismatch = null;
                var replay = new Thread(() => mismatch = Replay(peer!, sc.Exchanges, root));
                replay.Start();

                var got = new List<string>();
                Assert.Equal(Errno.NOERRNO, clientSock!.Release(out int fd));
                Errno e = GoferClient.NewGoferClient(ctx, "cont", fd, out GoferClient? g);
                got.Add($"new {ErrText(e)}");
                got.Add($"name {g!.ContainerName()}");
                e = g.DirentNames(ctx, out List<string> names);
                names.Sort(StringComparer.Ordinal);
                got.Add($"names {ErrText(e)} {string.Join(',', names)}");
                (string Path, uint Flags)[] ops =
                [
                    ("null", 2), ("dri/card0", 0x80800), ("net/tun", 1), ("missing", 0), ("dri/missing", 0),
                    ("nvidia-caps/nvidia-cap1/x", 0), ("ptmx", 0), ("dri", 0), ("dri", 2), ("zero/", 0),
                    ("nvidia-caps//nvidia-cap1/", 2),
                ];
                foreach ((string path, uint flags) in ops)
                {
                    e = g.OpenAt(ctx, path, flags, out int hostFD);
                    bool ok = e == Errno.NOERRNO && hostFD >= 0;
                    if (e == Errno.NOERRNO)
                    {
                        Posix.Close(hostFD);
                    }
                    got.Add($"open {path} {flags:x} {ErrText(e)} {B(ok)}");
                }
                g.Close();
                replay.Join();
                Assert.Null(mismatch);
                Assert.Equal(sc.Results, got);
            }
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    private sealed class Provider : IGoferClientProvider
    {
        public GoferClient? GetDevGoferClient(string contName) => null;
    }

    [Fact]
    public void ContextAccessors()
    {
        IContext ctx = Context.Background();
        Assert.Null(DevutilPkg.GoferClientFromContext(ctx));
        Assert.Null(DevutilPkg.GoferClientProviderFromContext(ctx));
        var p = new Provider();
        IContext withP = Context.WithValue(ctx, DevutilPkg.ContextID.CtxDevGoferClientProvider, p);
        Assert.Same(p, DevutilPkg.GoferClientProviderFromContext(withP));
        Assert.Null(DevutilPkg.GoferClientFromContext(withP));
    }
}
