// Replays tests/golden/gvxsdk/boot.txt, which oracle/gvxsdkgolden
// (boot_golden_test.go) writes from the real pkg/gvx: tmpfs mount data, PATH
// candidates, published socket paths, port forward rules, reboot statuses,
// mount coverage, image volume paths, ONLCR translation, the seccomp rules of
// the embedding process, and the line discipline of the guest terminal.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Sdk;
using Gvx.Usermem;
using Xunit;
using Linux = Gvx.Abi.Linux;

namespace Gvx.Tests;

public sealed class GvxSdkBootGoldenTests
{
    private static string Err(Exception? e) => e is null ? "ok" : e.Message;

    private static string ErrName(Errno e) => e switch
    {
        Errno.NOERRNO => "ok",
        GoErr.EOF => "EOF",
        Errno.EWOULDBLOCK => "EWOULDBLOCK",
        _ => e.Message(),
    };

    private static string Q(string s) => GoText.Quote(s);

    private static string QB(ReadOnlySpan<byte> b) => GoText.Quote(b);

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void BootGolden()
    {
        Assert.SkipUnless(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64,
            "the golden holds linux/amd64 system call numbers");
        var b = new StringBuilder();
        foreach (long n in (long[])[0, 1, 16 << 20])
        {
            b.Append($"tmpfsdata {n} {Q(GvxSdk.TmpfsMountData(n))}\n");
        }
        foreach ((string dir, string cmd) in new[] { ("", "ls"), ("/bin", "ls"), ("/bin/", "ls"), ("../x", "ls"), (".", "a/b") })
        {
            b.Append($"pathcand {Q(dir)} {Q(cmd)} {Q(GvxSdk.JoinPathCandidate(dir, cmd))}\n");
        }
        foreach ((string socket, string wd, string home, bool allow) in new[]
        {
            ("~/a.sock", "/w", "/h", false),
            ("~/a.sock", "/w", "", false),
            ("rel/a.sock", "/w", "/h", false),
            ("rel/a.sock", "", "/h", false),
            ("/abs//a.sock", "", "", false),
            ("/abs/../b.sock", "/w", "/h", true),
            ("~x/a.sock", "/w", "/h", false),
        })
        {
            string resolved = "";
            Exception? err = null;
            try
            {
                resolved = GvxSdk.ResolvePublishedHostSocketWith(socket, wd, home, allow);
            }
            catch (GvxException e)
            {
                err = e;
            }
            b.Append($"pubsock {Q(socket)} {Q(wd)} {Q(home)} {B(allow)} {Q(resolved)} {Err(err)}\n");
        }
        foreach (PortForward pf in new PortForward[]
        {
            new() { HostPort = 8080, GuestPort = 80 },
            new() { HostPort = 53, GuestPort = 53, Protocol = "udp", BindAddress = "0.0.0.0" },
            new() { GuestSocket = "/run/app.sock", HostSocket = "/tmp/h.sock" },
            new() { GuestSocket = "/run/app.sock", Protocol = "unix", BindAddress = "::1" },
            new() { GuestPort = 22, HostSocket = "/tmp/ssh.sock", Protocol = "tcp" },
        })
        {
            PortForwardRule r = GvxSdk.BuildPortForwardRule(pf);
            b.Append($"pfrule {Q(r.Proto)} {Q(r.HostIP)} {r.HostPort} {Q(r.GuestIP)} {r.GuestPort} {Q(r.HostSocket)} {Q(r.GuestSocket)} ok\n");
        }
        foreach (uint cmd in (uint[])[0x01234567, 0xcdef0123, 0x89abcdef, 0, 0x4321fedc, 0xa1b2c3d4, 7])
        {
            (WaitStatus ws, bool ok) = GvxSdk.RebootExitStatus(cmd);
            b.Append($"reboot {GoText.Hx(cmd)} {ws.Value} {B(ok)}\n");
        }
        Func<string, bool> covered = GvxSdk.CoveredByMount([new Mount { GuestPath = "/data" }, new Mount { GuestPath = "/a/b/" }, new Mount { GuestPath = "etc/ssl" }]);
        foreach (string p in (string[])["/data", "/data/x", "/datax", "/a/b", "/a/b/c", "/a", "/etc/ssl/certs", "/etc/sslx", "/data/../etc"])
        {
            b.Append($"covered {Q(p)} {B(covered(p))}\n");
        }
        foreach (string p in (string[])["/var/lib/docker", "/", "", "relative", "/dev/shm", "/dev/shm/x", "/proc/x", "/a/../b", "/a\0b", "/data", "/dev/shmx"])
        {
            b.Append($"imagevol {Q(p)} {B(Sandbox.ValidateImageVolumePath(p))}\n");
        }
        foreach (string s in (string[])["", "abc", "a\nb\n", "\n\n", "\r\n"])
        {
            b.Append($"onlcr {Q(s)} {QB(StdioFD.TranslateONLCR(Encoding.UTF8.GetBytes(s)))}\n");
        }
        b.Append($"rejected\n{GvxSdk.RejectedRules()}\n");
        foreach ((string name, Config cfg, bool hostDirs) in new[]
        {
            ("none", new Config { NetworkMode = NetworkMode.None }, false),
            ("hostdirs", new Config { NetworkMode = NetworkMode.None }, true),
            ("nat-forwards", new Config { NetworkMode = NetworkMode.NAT, PortForwards = [new PortForward { GuestPort = 80 }] }, false),
            ("udp-forward", new Config { NetworkMode = NetworkMode.NAT, PortForwards = [new PortForward { GuestPort = 53, Protocol = "udp" }] }, true),
            ("link", new Config { NetworkMode = NetworkMode.Link, PortForwards = [new PortForward { GuestSocket = "/s" }] }, false),
        })
        {
            b.Append($"embedder {name}\n{GvxSdk.EmbedderRules(cfg, hostDirs)}\n");
        }

        KernelTermios noncanon = Linux.DefaultReplicaTermios;
        noncanon.LocalFlags &= ~(uint)Linux.ICANON;
        KernelTermios noecho = Linux.DefaultReplicaTermios;
        noecho.LocalFlags &= ~(uint)(Linux.ECHO | Linux.ECHOCTL);
        noecho.LocalFlags |= (uint)Linux.ECHONL;
        KernelTermios strip = Linux.DefaultReplicaTermios;
        strip.InputFlags |= (uint)(Linux.ISTRIP | Linux.IUCLC | Linux.IGNCR);
        KernelTermios noutf8 = Linux.DefaultReplicaTermios;
        noutf8.InputFlags &= ~(uint)Linux.IUTF8;
        IContext ctx = Gvx.Context.Background();
        foreach ((string name, bool raw, KernelTermios? termios, string[] inputs) in new (string, bool, KernelTermios?, string[])[]
        {
            ("erase", true, null, ["ab\x7f" + "c\n"]),
            ("backspace", true, null, ["ab\bc\r"]),
            ("werase", true, null, ["hello wor_ld\x17x\n"]),
            ("kill", true, null, ["abc\x15" + "def\n"]),
            ("eof-empty", true, null, ["\x04"]),
            ("eof-line", true, null, ["xy\x04"]),
            ("intr", true, null, ["ab\x03", "c\n"]),
            ("quit-susp", true, null, ["\x1c\x1a\n"]),
            ("control-echo", true, null, ["a\x01\t\x7f\x7f\n"]),
            ("utf8-erase", true, null, ["x\u00e9\x7f\n"]),
            ("noutf8-erase", true, noutf8, ["x\u00e9\x7f\n"]),
            ("noncanon", true, noncanon, ["ab\x7f", "\n"]),
            ("noecho", true, noecho, ["secret\n"]),
            ("strip", true, strip, ["AB\u00e1\r\n"]),
            ("partial-line", true, null, ["pending"]),
            ("cooked-host", false, null, ["ab\x7f" + "c\n\x03"]),
        })
        {
            var tty = new TtyState(null, null, raw, 0, 0);
            if (termios is { } kt)
            {
                tty.SetTermios(kt, false);
            }
            b.Append($"tty {name}");
            foreach (string input in inputs)
            {
                byte[] inBytes = input == "AB\u00e1\r\n" ? [(byte)'A', (byte)'B', 0xe1, (byte)'\r', (byte)'\n'] : Encoding.UTF8.GetBytes(input);
                (bool keep, _, List<byte>? echo) = tty.ConsumeInputState(inBytes);
                b.Append($" in={QB(inBytes)} keep={B(keep)} echo={QB(echo is null ? [] : [.. echo])}");
            }
            b.Append(" read=");
            for (int i = 0; i < 4; i++)
            {
                byte[] buf = new byte[64];
                Errno err = tty.Read(ctx, IOSequence.OfBytes(buf), out long n);
                b.Append($"[{QB(buf.AsSpan(0, (int)n))} {ErrName(err)}]");
                if (err != Errno.NOERRNO)
                {
                    break;
                }
            }
            b.Append('\n');
        }
        string[] want = Golden.Lines("gvxsdk", "boot.txt");
        string[] got = b.ToString().TrimEnd('\n').Split('\n');
        for (int i = 0; i < Math.Min(want.Length, got.Length); i++)
        {
            if (WindowsHostPathLine(want[i]))
            {
                // The oracle ran on Linux; Windows filepath rules make these paths differ, as in Go on Windows.
                continue;
            }
            Assert.Equal(want[i], got[i]);
        }
        Assert.Equal(want.Length, got.Length);
    }

    // Lines whose host socket paths go through filepath on the host: the
    // golden comes from Linux, and Windows rules differ there as Go's do.
    private static bool WindowsHostPathLine(string line) =>
        OperatingSystem.IsWindows() && (line.StartsWith("pubsock ", StringComparison.Ordinal) || (line.StartsWith("pfrule ", StringComparison.Ordinal) && line.Contains(".sock", StringComparison.Ordinal)));
}
