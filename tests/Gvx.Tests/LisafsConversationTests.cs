using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Unet;

namespace Gvx.Tests;

/// <summary>
/// Replays the Go client and gofer conversation (oracle/lisafs_golden_test.go)
/// against the C# client: a peer thread checks every request frame byte for
/// byte and answers with the recorded response and FD count.
/// </summary>
public class LisafsConversationTests
{
    private sealed record Exchange(byte[] Req, int NumFDs, byte[] Resp);

    private static (List<Exchange> Exchanges, List<string> Results) Load()
    {
        var ex = new List<Exchange>();
        var res = new List<string>();
        byte[]? req = null;
        foreach (var line in Golden.Lines("lisafs", "conversation.txt"))
        {
            var f = line.Split(' ', 3);
            switch (f[0])
            {
                case "req":
                    req = Convert.FromHexString(f[1]);
                    break;
                case "resp":
                    ex.Add(new Exchange(req!, int.Parse(f[1], CultureInfo.InvariantCulture), Convert.FromHexString(f[2])));
                    break;
                default:
                    res.Add(line[4..]);
                    break;
            }
        }
        return (ex, res);
    }

    private static string ErrText(Errno e) => e == Errno.NOERRNO ? "ok" : e == GoErr.EOF ? "EOF" : $"errno_{(int)e}";

    private static string InodeText(Inode i)
    {
        var b = new byte[Inode.EncodedSize];
        i.MarshalUnsafe(b);
        return Convert.ToHexStringLower(b);
    }

    private static bool CloseHost(int fd)
    {
        if (fd >= 0)
        {
            Posix.Close(fd);
        }
        return fd >= 0;
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void ClientMatchesGoConversation()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var (exchanges, want) = Load();
        Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var clientSock, out var peer));
        string? mismatch = null;
        var replay = new Thread(() =>
        {
            foreach (var x in exchanges)
            {
                var hdr = new byte[8];
                if (SockCommunicator.ReadFrom(peer!, hdr, 0, out _) != Errno.NOERRNO)
                {
                    mismatch ??= "client closed early";
                    return;
                }
                var msg = new byte[8 + BitConverter.ToUInt32(hdr)];
                hdr.CopyTo(msg, 0);
                if (msg.Length > 8)
                {
                    SockCommunicator.ReadFrom(peer!, msg.AsSpan(8), 0, out _);
                }
                if (!msg.AsSpan().SequenceEqual(x.Req))
                {
                    mismatch ??= $"request differs:\n go {Convert.ToHexStringLower(x.Req)}\n cs {Convert.ToHexStringLower(msg)}";
                }
                var fds = new int[x.NumFDs];
                for (int i = 0; i < fds.Length; i++)
                {
                    fds[i] = Posix.Open("/dev/null"u8, 2, 0);
                }
                SockCommunicator.WriteTo(peer!, x.Resp, fds);
                foreach (int fd in fds)
                {
                    Posix.Close(fd);
                }
            }
            // Wait for the client to hang up.
            SockCommunicator.ReadFrom(peer!, new byte[1], 0, out _);
            peer!.Close();
        });
        replay.Start();

        var got = new List<string>();
        Assert.Equal(Errno.NOERRNO, Client.NewClient(clientSock!, out var client, out var rootIno, out int hostFD));
        got.Add($"mount {InodeText(rootIno)} {B(CloseHost(hostFD))}");
        var rootFD = client!.NewFD(rootIno.ControlFD);
        var e = rootFD.Walk(new SizedString("file"), out var fileIno);
        got.Add($"walk {ErrText(e)} {InodeText(fileIno)}");
        e = rootFD.Walk(new SizedString("missing"), out _);
        got.Add($"walk-missing {ErrText(e)}");
        e = rootFD.WalkMultiple(["dir"u8.ToArray(), "sub"u8.ToArray(), "none"u8.ToArray()], out byte status, out var inodes);
        got.Add($"walk-multiple {ErrText(e)} {status} {inodes.Length}");
        foreach (var i in inodes)
        {
            got.Add($"walk-multiple-inode {InodeText(i)}");
        }
        e = rootFD.WalkStat([[], "file"u8.ToArray()], out var stats);
        got.Add($"walk-stat {ErrText(e)} {stats.Length}");
        var fileFD = client.NewFD(fileIno.ControlFD);
        var st = new Statx();
        e = fileFD.StatTo(ref st);
        got.Add($"stat {ErrText(e)} {st.Size} {st.Ino}");
        e = fileFD.OpenAt(2, out ulong openID, out int openHost);
        got.Add($"open {ErrText(e)} {openID} {B(CloseHost(openHost))}");
        var openFD = client.NewFD(openID);
        var buf = new byte[64];
        e = openFD.Read(buf, 2, out ulong n);
        got.Add($"read {ErrText(e)} {n} {Convert.ToHexStringLower(buf.AsSpan(0, (int)n))}");
        e = openFD.Write("hello"u8.ToArray(), 3, out n);
        got.Add($"write {ErrText(e)} {n}");
        e = openFD.Read(buf.AsMemory(0, 10), 0, out n);
        got.Add($"read2 {ErrText(e)} {n} {Convert.ToHexStringLower(buf.AsSpan(0, (int)n))}");
        e = rootFD.OpenCreateAt(new SizedString("new"), 2, 0x1a4, Lisafs.Lisafs.NoUID, Lisafs.Lisafs.NoGID, out var newIno, out ulong newID, out int newHost);
        got.Add($"create {ErrText(e)} {InodeText(newIno)} {newID} {B(CloseHost(newHost))}");
        e = rootFD.MkdirAt(new SizedString("d2"), 0x1ed, Lisafs.Lisafs.NoUID, Lisafs.Lisafs.NoGID, out var dirIno);
        got.Add($"mkdir {ErrText(e)} {InodeText(dirIno)}");
        e = rootFD.SymlinkAt(new SizedString("ln"), new SizedString("file"), Lisafs.Lisafs.NoUID, Lisafs.Lisafs.NoGID, out var lnIno);
        got.Add($"symlink {ErrText(e)} {InodeText(lnIno)}");
        var lnFD = client.NewFD(lnIno.ControlFD);
        e = lnFD.ReadLinkAt(out var target);
        got.Add($"readlink {ErrText(e)} {Encoding.UTF8.GetString(target)}");
        e = rootFD.LinkAt(fileIno.ControlFD, new SizedString("hard"), out var hardIno);
        got.Add($"link {ErrText(e)} {InodeText(hardIno)}");
        e = rootFD.MknodAt(new SizedString("fifo"), 0x1000 | 0x1a4, Lisafs.Lisafs.NoUID, Lisafs.Lisafs.NoGID, 0, 0, out var fifoIno);
        got.Add($"mknod {ErrText(e)} {InodeText(fifoIno)}");
        e = fileFD.SetStat(0x200, 0, 0, 0, 7, default, default, out uint mask, out var serr);
        got.Add($"setstat {ErrText(e)} {mask} {ErrText(serr)}");
        var sfs = new StatFS();
        e = rootFD.StatFSTo(ref sfs);
        got.Add($"statfs {ErrText(e)} {sfs.Type} {sfs.NameLength}");
        got.Add($"allocate {ErrText(openFD.Allocate(0, 0, 100))}");
        e = rootFD.OpenAt(0, out ulong dirOpenID, out int dirHost);
        got.Add($"open-dir {ErrText(e)} {dirOpenID} {B(CloseHost(dirHost))}");
        e = client.NewFD(dirOpenID).Getdents64(4096, out var dirents);
        got.Add($"getdents {ErrText(e)} {dirents.Length}");
        foreach (var d in dirents)
        {
            got.Add($"dirent {d.Ino} {d.Off} {d.Type} {d.Name}");
        }
        got.Add($"unlink {ErrText(rootFD.UnlinkAt(new SizedString("hard"), 0))}");
        got.Add($"rename {ErrText(rootFD.RenameAt(new SizedString("new"), rootIno.ControlFD, new SizedString("new2"), 0))}");
        got.Add($"rename2 {ErrText(rootFD.RenameAt(new SizedString("new2"), rootIno.ControlFD, new SizedString("file"), 1))}");
        got.Add($"sync {ErrText(openFD.Sync())}");
        got.Add($"flush {ErrText(openFD.Flush())}");
        got.Add($"getxattr {ErrText(fileFD.GetXattr(new SizedString("user.x"), 64, out _))}");
        var bad = client.NewFD(9999);
        got.Add($"stat-bad {ErrText(bad.StatTo(ref st))}");
        got.Add($"syncfds {ErrText(client.SyncFDs([openID, newID]))}");
        foreach (ulong id in new[] { openID, newID, dirOpenID, lnIno.ControlFD, fileIno.ControlFD })
        {
            client.CloseFD(id, false);
        }
        got.Add($"flushcloses {ErrText(client.FlushCloses())}");
        client.Close();
        replay.Join();
        Assert.Null(mismatch);
        Assert.Equal(want, got);
    }
}
