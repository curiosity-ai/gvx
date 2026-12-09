// The C# twin of oracle/gvxbootdriver/main.go: boots one sandbox through
// Gvx.Sdk with the same flags and the same output rules.
//
// Never run it outside a fresh mount namespace (unshare -m --propagation
// private): it boots a sandbox.

using System.Text;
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
string memory = "";
var layers = new List<string>();
var mounts = new List<string>();
var volumes = new List<string>();
var tmpfs = new List<string>();
var envs = new List<string>();

Stream stderr = Console.OpenStandardError();

void Fail(string stage, string message)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: {stage}: {message}\n"));
    stderr.Flush();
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
    bool isBool = name is "lockdown" or "readonly-root" or "stdin";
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
        case "tmpfs": tmpfs.Add(value); break;
        case "env": envs.Add(value); break;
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

Sandbox sb;
try
{
    sb = Sandbox.New(CancellationToken.None, cfg);
}
catch (Exception e) when (e is GvxException or IOException or InvalidOperationException)
{
    Fail("new", e.Message);
    return 125;
}
(int code, Exception? err) = sb.Run(CancellationToken.None);
if (err is not null)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: run: {err.Message}\n"));
}
if (sb.Close() is { } cerr)
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: close: {cerr.Message}\n"));
}
// GVXBOOT_ALLOC_REPORT=1 reports the bytes the process allocated, for the
// bench mode of scripts/gvx-boot-e2e.sh.
if (Environment.GetEnvironmentVariable("GVXBOOT_ALLOC_REPORT") == "1")
{
    stderr.Write(Encoding.UTF8.GetBytes($"gvxbootdriver: allocated {GC.GetTotalAllocatedBytes(true)} bytes\n"));
}
stderr.Flush();
Environment.Exit(code);
return code;
