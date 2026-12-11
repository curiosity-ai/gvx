// The C# twin of oracle/gvxbootdriver/main.go: boots one sandbox through
// Gvx.Sdk with the same flags and the same output rules.
//
// Never run it outside a fresh mount namespace (unshare -m --propagation
// private): it boots a sandbox.

using System.Net.Sockets;
using System.Text;
using Gvx;
using Gvx.Sdk;

var cfg = new Config
{
    Platform = "systrap",
    NetworkMode = "none",
    DisableHostLockdown = true,
    Argv = [],
    Envv = [],
};
bool stdin = false;
bool resetVolumeDir = false;
string memory = "";
var layers = new List<string>();
var mounts = new List<string>();
var volumes = new List<string>();
var serves = new List<string>();
var tmpfs = new List<string>();
var envs = new List<string>();
var unixFwds = new List<string>();
var hostEchos = new List<string>();
var publishUnix = new List<string>();
var hostDials = new List<string>();
string controlSock = "";
string wgPeer = "";
string wgHostPeer = "";
string restoreDir = "";
int delayMS = 0;
Gvx.GvxControl.NetConn? ctlConn = null;
var ctlCalls = new List<string>();

Stream stderr = Console.OpenStandardError();

void Fail(string stage, string message)
{
    ExtRecorder.Print(stderr);
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: {stage}: {message}\n"));
    stderr.Flush();
    WgPeer.Stop();
    Environment.Exit(125);
}

// The rules of Go's flag package: -name value, -name=value, --name, and
// bool flags without a value; "--" or the first non-flag ends the flags.
int i = 0;
while (i < args.Length)
{
    string a = args[i];
    if (a == "--")
    {
        i++;
        break;
    }
    if (a.Length < 2 || a[0] != '-')
    {
        break;
    }
    string name = a.TrimStart('-');
    string? value = null;
    int eq = name.IndexOf('=', StringComparison.Ordinal);
    if (eq >= 0)
    {
        value = name[(eq + 1)..];
        name = name[..eq];
    }
    i++;
    bool isBool = name is "lockdown" or "readonly-root" or "stdin" or "reset-volume-dir" or "tty";
    if (isBool)
    {
        bool b = value is null || value == "true";
        switch (name)
        {
            case "lockdown":
                cfg.DisableHostLockdown = !b;
                break;
            case "readonly-root":
                cfg.ReadOnlyRoot = b;
                break;
            case "reset-volume-dir":
                resetVolumeDir = b;
                break;
            case "tty":
                cfg.TTY = b;
                break;
            default:
                stdin = b;
                break;
        }
        continue;
    }
    if (value is null)
    {
        if (i >= args.Length)
        {
            Fail("flags", $"flag needs an argument: -{name}");
        }
        value = args[i++];
    }
    switch (name)
    {
        case "network": cfg.NetworkMode = value; break;
        case "platform": cfg.Platform = value; break;
        case "binary": cfg.BinaryPath = value; break;
        case "workdir": cfg.WorkDir = value; break;
        case "user": cfg.User = value; break;
        case "hostname": cfg.Hostname = value; break;
        case "memory": memory = value; break;
        case "layer": layers.Add(value); break;
        case "mount": mounts.Add(value); break;
        case "volume": volumes.Add(value); break;
        case "serve": serves.Add(value); break;
        case "tmpfs": tmpfs.Add(value); break;
        case "env": envs.Add(value); break;
        case "volume-dir": cfg.VolumeDir = value; break;
        case "unix-forward": unixFwds.Add(value); break;
        case "host-echo": hostEchos.Add(value); break;
        case "publish-unix": publishUnix.Add(value); break;
        case "host-dial": hostDials.Add(value); break;
        case "root-volume": cfg.RootVolume = value; break;
        case "checkpoint-dir": cfg.CheckpointDir = value; break;
        case "restore": restoreDir = value; break;
        case "delay": delayMS = int.Parse(value, System.Globalization.CultureInfo.InvariantCulture); break;
        case "control": controlSock = value; break;
        case "wg-peer": wgPeer = value; break;
        case "wg-host-peer": wgHostPeer = value; break;
        case "ctl": ctlCalls.Add(value); break;
        case "ext": (cfg.Extensions ??= []).Add(ExtRecorder.Parse(value)); break;
        default: Fail("flags", $"flag provided but not defined: -{name}"); break;
    }
}
cfg.Argv = [.. args[i..]];
cfg.Envv = envs;
cfg.Stdout = Console.OpenStandardOutput();
cfg.Stderr = stderr;
if (stdin)
{
    cfg.Stdin = Console.OpenStandardInput();
}
if (resetVolumeDir && cfg.VolumeDir.Length != 0 && Directory.Exists(cfg.VolumeDir))
{
    Directory.Delete(cfg.VolumeDir, recursive: true);
}
try
{
    if (memory.Length != 0)
    {
        cfg.Resources = cfg.Resources with { MemoryBytes = GvxSdk.ParseMemory(memory) };
    }
}
catch (GvxException e)
{
    Fail("memory", e.Message);
}
foreach (string l in layers)
{
    try
    {
        (cfg.OCILayerTars ??= []).Add(File.ReadAllBytes(l));
    }
    catch (IOException e)
    {
        Fail("layer", e.Message);
    }
}
foreach ((List<string> specs, string stage, Func<string, Mount> parse) in new (List<string>, string, Func<string, Mount>)[]
{
    (mounts, "mount", GvxSdk.ParseMount),
    (volumes, "volume", GvxSdk.ParseVolume),
    (tmpfs, "tmpfs", GvxSdk.ParseTmpfs),
})
{
    foreach (string s in specs)
    {
        try
        {
            (cfg.Mounts ??= []).Add(parse(s));
        }
        catch (GvxException e)
        {
            Fail(stage, e.Message);
        }
    }
}

foreach (string s in serves)
{
    try
    {
        (cfg.ServeMounts ??= []).Add(GvxSdk.ParseServeMount(s));
    }
    catch (GvxException e)
    {
        Fail("serve", e.Message);
    }
}

if (wgPeer.Length != 0)
{
    try
    {
        cfg.WireGuardConfigPath = WgPeer.Start(wgPeer);
        cfg.NetworkMode = NetworkMode.WireGuard;
    }
    catch (Exception e) when (e is InvalidOperationException or IOException or System.ComponentModel.Win32Exception)
    {
        Fail("wg-peer", e.Message);
    }
}
if (wgHostPeer.Length != 0)
{
    try
    {
        cfg.Argv = WgPeer.StartHost(wgHostPeer, cfg.Argv ?? []);
    }
    catch (Exception e) when (e is InvalidOperationException or IOException or System.ComponentModel.Win32Exception)
    {
        Fail("wg-host-peer", e.Message);
    }
}

foreach (string s in unixFwds)
{
    try
    {
        (cfg.UnixForwards ??= []).Add(GvxSdk.ParseUnixForward(s));
    }
    catch (GvxException e)
    {
        Fail("unix-forward", e.Message);
    }
}
foreach (string s in publishUnix)
{
    int eqi = s.IndexOf('=', StringComparison.Ordinal);
    (cfg.PortForwards ??= []).Add(new PortForward { Protocol = "unix", HostSocket = eqi < 0 ? s : s[..eqi], GuestSocket = eqi < 0 ? "" : s[(eqi + 1)..] });
}
foreach (string p in hostEchos)
{
    File.Delete(p);
    var ln = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    ln.Bind(new UnixDomainSocketEndPoint(p));
    ln.Listen(16);
    new Thread(() => ServeHostEcho(ln)) { IsBackground = true }.Start();
}

if (controlSock.Length != 0)
{
    File.Delete(controlSock);
    try
    {
        cfg.ControlListener = Gvx.GvxControl.Endpoint.Listen("unix:" + controlSock, new Gvx.GvxControl.Endpoint.ListenOptions()).Listener;
        // Connect before New: the host lockdown forbids new sockets.
        var cs = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        cs.Connect(new UnixDomainSocketEndPoint(controlSock));
        ctlConn = Gvx.GvxControl.NetConn.FromSocket(cs);
    }
    catch (SocketException e)
    {
        Fail("control", e.Message);
    }
    catch (Gvx.Runsc.RunscException e)
    {
        Fail("control", e.Message);
    }
}

Thread.Sleep(delayMS);
Sandbox sb;
try
{
    sb = restoreDir.Length != 0
        ? Sandbox.Restore(CancellationToken.None, cfg, new RestoreOptions { Dir = restoreDir })
        : Sandbox.New(CancellationToken.None, cfg);
}
catch (Exception e) when (e is GvxException or IOException or InvalidOperationException)
{
    Fail(restoreDir.Length != 0 ? "restore" : "new", e.Message);
    return 125;
}
Task<string>? ctlOut = null;
Thread? ctlServe = null;
if (controlSock.Length != 0)
{
    ctlServe = new Thread(() =>
    {
        try
        {
            sb.ServeControl(CancellationToken.None);
        }
        catch (Exception e) when (e is GvxException or Gvx.Runsc.RunscException)
        {
        }
    })
    { IsBackground = true };
    ctlServe.Start();
    var script = new CtlScript(ctlConn!, ctlCalls);
    ctlOut = Task.Factory.StartNew(() => script.Run(CancellationToken.None), TaskCreationOptions.LongRunning);
}
var dialResults = new List<Task<string>>();
foreach (string d in hostDials)
{
    dialResults.Add(Task.Factory.StartNew(() => HostDial(d), TaskCreationOptions.LongRunning));
}
(int code, Exception? err) = sb.Run(CancellationToken.None);
if (err is not null)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: run: {err.Message}\n"));
}
for (int di = 0; di < hostDials.Count; di++)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: host-dial {hostDials[di]}: {dialResults[di].Result}\n"));
}
if (ctlOut is not null)
{
    stderr.Write(Encoding.UTF8.GetBytes(ctlOut.Result));
    using var shutCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    try
    {
        sb.ShutdownControl(shutCts.Token);
    }
    catch (Gvx.Runsc.RunscException)
    {
    }
}
if (sb.Close() is { } cerr)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: close: {cerr.Message}\n"));
}
ExtRecorder.Print(stderr);
ctlServe?.Join();
// GVXBOOT_ALLOC_REPORT=1 reports the bytes the process allocated, for the
// bench mode of scripts/gvx-boot-e2e.sh.
if (Environment.GetEnvironmentVariable("GVXBOOT_ALLOC_REPORT") == "1")
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: allocated {GC.GetTotalAllocatedBytes(true)} bytes\n"));
}
stderr.Flush();
WgPeer.Stop();
Environment.Exit(code);
return code;

// Answers each connection with "host echo: " and the bytes it sent before it
// half-closed (Go: serveHostEcho).
static void ServeHostEcho(Socket ln)
{
    while (true)
    {
        Socket c;
        try
        {
            c = ln.Accept();
        }
        catch (SocketException)
        {
            return;
        }
        new Thread(() =>
        {
            using (c)
            {
                try
                {
                    byte[] got = ReadAll(c);
                    c.Send([.. "host echo: "u8, .. got]);
                }
                catch (SocketException)
                {
                }
            }
        }) { IsBackground = true }.Start();
    }
}

static byte[] ReadAll(Socket c)
{
    var ms = new MemoryStream();
    byte[] buf = new byte[4096];
    int n;
    while ((n = c.Receive(buf)) > 0)
    {
        ms.Write(buf, 0, n);
    }
    return ms.ToArray();
}

// Sends TEXT to the host socket PATH of spec PATH:TEXT once it accepts and
// reports the reply (Go: hostDial).
static string HostDial(string spec)
{
    int colon = spec.IndexOf(':', StringComparison.Ordinal);
    string path = colon < 0 ? spec : spec[..colon];
    string text = colon < 0 ? "" : spec[(colon + 1)..];
    bool lastErr = false;
    for (int i = 0; i < 300; i++)
    {
        using var c = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            c.Connect(new UnixDomainSocketEndPoint(path));
        }
        catch (SocketException)
        {
            lastErr = true;
            Thread.Sleep(100);
            continue;
        }
        try
        {
            c.Send(Encoding.UTF8.GetBytes(text));
        }
        catch (SocketException)
        {
            return "write failed";
        }
        c.Shutdown(SocketShutdown.Send);
        try
        {
            return GoText.Quote(ReadAll(c));
        }
        catch (SocketException)
        {
            return "read failed";
        }
    }
    return $"dial failed: {(lastErr ? "true" : "false")}";
}
