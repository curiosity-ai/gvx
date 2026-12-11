// Twin of oracle/bench_goferfs_test.go: lisafs client round trips to the
// gofer server of runsc/gofer/fs over a flipcall channel.

using BenchmarkDotNet.Attributes;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Runsc.Gofer.Fs;
using GoferConfig = Gvx.Runsc.Gofer.Fs.Config;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class GoferFsBench
{
    private readonly byte[] _buf = new byte[4096];
    private readonly byte[][] _names = ["dir"u8.ToArray(), "file"u8.ToArray()];
    private string _root = "";
    private Server _server = null!;
    private Client _client = null!;
    private ClientFD _rootFD;
    private ClientFD _openFD;

    [GlobalSetup]
    public void Setup()
    {
        _root = Directory.CreateTempSubdirectory("gfbench").FullName;
        Directory.CreateDirectory(Path.Combine(_root, "dir"));
        File.WriteAllBytes(Path.Combine(_root, "dir", "file"), new byte[8192]);
        if (Fs.ProcSelfFD() < 0)
        {
            Fs.OpenProcSelfFD("/proc/self/fd");
        }
        _server = new Server();
        Gvx.Unet.Socket.SocketPair(false, out var clientSock, out var serverSock);
        _server.CreateConnection(serverSock!, _root, Fs.ConnectionOpts(false), Fs.NewConnectionImpl(new GoferConfig()), out var conn);
        _server.StartConnection(conn!);
        Client.NewClient(clientSock!, out var client, out var root, out _);
        _client = client!;
        _client.StartChannels();
        _rootFD = _client.NewFD(root.ControlFD);
        _rootFD.WalkMultiple(_names, out byte status, out var inodes);
        if (status != Gvx.Lisafs.Lisafs.WalkSuccess)
        {
            throw new InvalidOperationException("GoferFs setup walk failed");
        }
        _client.NewFD(inodes[1].ControlFD).OpenAt(0, out ulong openID, out int hostFD);
        if (hostFD >= 0)
        {
            Posix.Close(hostFD);
        }
        _openFD = _client.NewFD(openID);
        if (PRead() != 4096 || WalkStat() != 2)
        {
            throw new InvalidOperationException("GoferFs setup failed");
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Close();
        _server.Wait();
        _server.Destroy();
        Directory.Delete(_root, recursive: true);
    }

    [Benchmark(Description = "GoferFs/PRead")]
    public ulong PRead()
    {
        _openFD.Read(_buf, 0, out ulong n);
        return n;
    }

    [Benchmark(Description = "GoferFs/WalkStat")]
    public int WalkStat()
    {
        _rootFD.WalkStat(_names, out var stats);
        return stats.Length;
    }
}
