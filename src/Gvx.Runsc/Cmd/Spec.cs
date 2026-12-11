// Port of runsc/cmd/spec.go: the "spec" command, which writes a starter OCI
// bundle config.json.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;
using OciSpec = Gvx.Specs.Spec;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>
/// Implements the "spec" command (Go: cmd.Spec). Named SpecCommand because a
/// type named Spec in this namespace would hide the OCI Spec in its subpackages.
/// </summary>
public sealed class SpecCommand : ISubCommand
{
    private readonly StringValue _bundle = new();
    private readonly StringValue _cwd = new();
    private readonly StringValue _netns = new();
    private readonly BoolValue _tpu = new();

    public string Name() => "spec";

    public string Synopsis() => "create a new OCI bundle specification file";

    public string Usage() => """
        spec [options] [-- args...] - create a new OCI bundle specification file.

        The spec command creates a new specification file (config.json) for a new OCI
        bundle.

        The specification file is a starter file that runs the command specified by
        'args' in the container. If 'args' is not specified the default is to run the
        'sh' program.

        While a number of flags are provided to change values in the specification, you
        can examine the file and edit it to suit your needs after this command runs.
        You can find out more about the format of the specification file by visiting
        the OCI runtime spec repository:
        https://github.com/opencontainers/runtime-spec/

        EXAMPLE:
            $ mkdir -p bundle/rootfs
            $ cd bundle
            $ runsc spec -- /hello
            $ docker export $(docker create hello-world) | tar -xf - -C rootfs
            $ sudo runsc run hello


        """;

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_bundle, "bundle", ".", "path to the root of the OCI bundle");
        f.StringVar(_cwd, "cwd", "/", "working directory that will be set for the executable, this value MUST be an absolute path");
        f.StringVar(_netns, "netns", "", "network namespace path");
        f.BoolVar(_tpu, "tpu", false, "whether to configure the container with access to TPU devices");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        string[] containerArgs = f.Args();
        if (containerArgs.Length == 0)
        {
            containerArgs = ["sh"];
        }
        string confPath = GoPath.Join(_bundle.Value, "config.json");
        if (GoOs.TryStat(confPath, out _) != Gvx.Errors.Errno.ENOENT)
        {
            RunscUtil.Fatalf($"file {GoText.Quote(confPath)} already exists");
        }
        GoFile configFile;
        try
        {
            configFile = GoOs.OpenFile(confPath, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT, 0x1b4);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            RunscUtil.Fatalf($"opening file {GoText.Quote(confPath)}: {e.Message}");
            throw;
        }
        using (configFile)
        {
            try
            {
                WriteSpec(configFile, _cwd.Value, _netns.Value, containerArgs, _tpu.Value);
            }
            catch (IOException e)
            {
                RunscUtil.Fatalf($"writing to {GoText.Quote(confPath)}: {e.Message}");
            }
        }
        return ExitStatus.ExitSuccess;
    }

    private static uint Major(ulong dev) => (uint)((dev >> 8) & 0xfff);

    private static uint Minor(ulong dev) => (uint)((dev & 0xff) | ((dev >> 12) & 0xfff00));

    /// <summary>Returns the VFIO and accel character devices under prefix (Go: findAllTPUs).</summary>
    internal static List<LinuxDevice> FindAllTPUs(string testDevicePrefix)
    {
        List<string> paths = GoGlob.Glob(GoPath.Join(testDevicePrefix, "/dev/vfio/*"));
        paths.AddRange(GoGlob.Glob(GoPath.Join(testDevicePrefix, "/dev/accel*")));
        var devs = new List<LinuxDevice>();
        Span<byte> raw = stackalloc byte[256];
        foreach (string path in paths)
        {
            int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, GoOs.CString(path), raw, 0);
            if (r < 0)
            {
                RunscUtil.Errorf($"failed to stat {GoText.Quote(path)}: stat {path}: {HostErrno.FromResult(r).HostMessage()}");
                continue;
            }
            Gvx.Fsutil.Stat st = Gvx.Fsutil.Fsutil.DecodeStat(raw);
            if ((st.Mode & 0xf000) != 0x2000)
            {
                RunscUtil.Infof($"Skipping non-character device file {GoText.Quote(path)}");
                continue;
            }
            devs.Add(new LinuxDevice
            {
                Path = path,
                Type = "c",
                Major = Major(st.Rdev),
                Minor = Minor(st.Rdev),
                FileMode = 0x1b6,
                UID = 0,
                GID = 0,
            });
        }
        return devs;
    }

    /// <summary>Writes the starter spec as indented JSON (Go: writeSpec).</summary>
    internal static void WriteSpec(Stream w, string cwd, string netns, string[] args, bool tpu)
    {
        string[] caps = ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"];
        var spec = new OciSpec
        {
            Version = "1.0.0",
            Process = new Process
            {
                User = new User { UID = 0, GID = 0 },
                Args = [.. args],
                Env = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm"],
                Cwd = cwd,
                Capabilities = new LinuxCapabilities
                {
                    Bounding = [.. caps],
                    Effective = [.. caps],
                    Inheritable = [.. caps],
                    Permitted = [.. caps],
                    Ambient = [],
                },
                Rlimits = [new POSIXRlimit { Type = "RLIMIT_NOFILE", Hard = 1024, Soft = 1024 }],
            },
            Root = new Root { Path = "rootfs", Readonly = true },
            Hostname = "runsc",
            Mounts =
            [
                new Mount { Destination = "/proc", Type = "proc", Source = "proc" },
                new Mount { Destination = "/dev", Type = "tmpfs", Source = "tmpfs" },
                new Mount { Destination = "/sys", Type = "sysfs", Source = "sysfs", Options = ["nosuid", "noexec", "nodev", "ro"] },
            ],
            Linux = new Linux
            {
                Namespaces =
                [
                    new LinuxNamespace { Type = "pid" },
                    new LinuxNamespace { Type = "network", Path = netns },
                    new LinuxNamespace { Type = "ipc" },
                    new LinuxNamespace { Type = "uts" },
                    new LinuxNamespace { Type = "mount" },
                ],
            },
        };
        if (tpu)
        {
            spec.Linux.Devices ??= [];
            spec.Linux.Devices.AddRange(FindAllTPUs(""));
        }
        byte[] b = SpecJson.MarshalIndent(spec, "", "    ");
        w.Write(b);
        w.Write("\n"u8);
    }
}
