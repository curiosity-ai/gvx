// Port of runsc/cmd/mitigate.go, mitigate_extras.go, cpu_features.go,
// features.go, and platforms.go: host helper commands.

using System.Runtime.InteropServices;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Mitigate;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Platform.Platformdesc;
using Gvx.Specs;
using ArmCpuid = Gvx.Cpuid.Arm64.Cpuid;
using MitigatePkg = Gvx.Runsc.Mitigate.Mitigate;
using OciSpec = Gvx.Specs.Spec;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;
using X86Cpuid = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Runsc.Cmd;

/// <summary>Enables and disables SMT and reads the host CPUs (Go: machineControl).</summary>
public interface IMachineControl
{
    void Enable();

    void Disable();

    CPUSet GetCPUs();
}

/// <summary>Implements the "mitigate" command (Go: cmd.Mitigate).</summary>
public sealed class Mitigate : ISubCommand
{
    private const string CpuInfo = "/proc/cpuinfo";
    private const string SmtPath = "/sys/devices/system/cpu/smt/control";

    private readonly BoolValue _dryRun = new();
    private readonly BoolValue _reverse = new();

    /// <summary>The machine to act on; Execute sets the host's.</summary>
    public IMachineControl? Control { get; set; }

    public string Name() => "mitigate";

    public string Synopsis() => "mitigate mitigates the underlying system against side channel attacks";

    public string Usage() => $"mitigate [flags]\n\nmitigate mitigates a system to the \"MDS\" vulnerability by writing \"off\" to {GoText.Quote(SmtPath)}. CPUs can be restored by writing \"on\" to the same file or rebooting your system.\n\nThe command can be reversed with --reverse, which writes \"on\" to the file above.";

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_dryRun, "dryrun", false, "run the command without changing system");
        f.BoolVar(_reverse, "reverse", false, "reverse mitigate by enabling all CPUs");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm)
        {
            Log.Warningf($"As ARM is not affected by MDS, mitigate does not support ARM machines.");
            _reverse.Value = true;
        }
        if (f.NArg() != 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        Control = new MachineControlImpl();
        return Run();
    }

    /// <summary>Mitigates with <see cref="Control"/> (Go: execute).</summary>
    public ExitStatus Run()
    {
        CPUSet beforeSet;
        try
        {
            beforeSet = Control!.GetCPUs();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"Get before CPUSet failed: {e.Message}");
        }
        Log.Infof($"CPUs before: {beforeSet}");
        try
        {
            DoEnableDisable(beforeSet);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"Enabled/Disable action failed on {GoText.Quote(SmtPath)}: {e.Message}");
        }
        CPUSet afterSet;
        try
        {
            afterSet = Control.GetCPUs();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"Get after CPUSet failed: {e.Message}");
        }
        Log.Infof($"CPUs after: {afterSet}");
        return ExitStatus.ExitSuccess;
    }

    private void DoEnableDisable(CPUSet set)
    {
        if (_reverse.Value)
        {
            if (_dryRun.Value)
            {
                Log.Infof($"Skipping reverse action because dryrun is set.");
                return;
            }
            Control!.Enable();
            return;
        }
        if (_dryRun.Value)
        {
            Log.Infof($"Skipping mitigate action because dryrun is set.");
            return;
        }
        if (set.IsVulnerable())
        {
            Control!.Disable();
            return;
        }
        Log.Infof($"CPUs not vulnerable. Skipping disable call.");
    }

    private sealed class MachineControlImpl : IMachineControl
    {
        public void Enable() => CheckFileExistsOnWrite("enable", "on");

        public void Disable() => CheckFileExistsOnWrite("disable", "off");

        private static void CheckFileExistsOnWrite(string op, string data)
        {
            try
            {
                GoOs.WriteFile(SmtPath, System.Text.Encoding.ASCII.GetBytes(data), 0x1a4);
            }
            catch (Exception e) when (GoOs.IsNotExist(e))
            {
                Log.Infof($"File {GoText.Quote(SmtPath)} does not exist for operation {op}. This machine probably has no smt control.");
            }
        }

        public CPUSet GetCPUs()
        {
            byte[] data;
            try
            {
                data = GoOs.ReadFile(CpuInfo);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"failed to read {CpuInfo}: {e.Message}", e);
            }
            try
            {
                return MitigatePkg.NewCPUSet(System.Text.Encoding.UTF8.GetString(data));
            }
            catch (Exception e) when (e is RunscException or FormatException)
            {
                throw new RunscException($"getCPUs: {e.Message}", e);
            }
        }
    }
}

/// <summary>Implements the "cpu-features" command (Go: cmd.CPUFeatures).</summary>
public sealed class CPUFeatures : ISubCommand
{
    private readonly BoolValue _bitmask = new();

    public string Name() => "cpu-features";

    public string Synopsis() => "list CPU features supported on current machine";

    public string Usage() => "cpu-features [flags]\n";

    public void SetFlags(FlagSet f) => f.BoolVar(_bitmask, "bitmask", false, "outputs CPU features as comma-separated hex uint32 block bitmasks.");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        string output;
        if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64)
        {
            ArmCpuid.Initialize();
            Gvx.Cpuid.Arm64.FeatureSet hfs = ArmCpuid.HostFeatureSet().Fixed();
            output = _bitmask.Value ? hfs.FeatureMaskString() : string.Join(',', hfs.FeatureNames());
        }
        else
        {
            X86Cpuid.Initialize();
            Gvx.Cpuid.Amd64.FeatureSet hfs = X86Cpuid.HostFeatureSet().Fixed();
            output = _bitmask.Value ? hfs.FeatureMaskString() : string.Join(',', hfs.FeatureNames());
        }
        GoProcess.Stdout.Write(output + "\n");
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "features" command (Go: cmd.Features).</summary>
public sealed class Features : ISubCommand
{
    public string Name() => "features";

    public string Synopsis() => "list CPU features supported on current machine";

    public string Usage() => "features\n";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        GoProcess.Stdout.Write(System.Text.Encoding.UTF8.GetString(SpecJson.MarshalIndent(SU.Features(), "", "  ")) + "\n");
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "platforms" help topic (Go: cmd.Platforms).</summary>
public sealed class Platforms : ICommand
{
    public string Name() => "platforms";

    public string Synopsis() => "Print a list of available platforms.";

    public string Usage() => "platforms [options] - Print available platforms.\n";

    public void SetFlags(FlagSet f)
    {
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        foreach (string p in Platformdesc.List())
        {
            GoProcess.Stdout.Write(p + "\n");
        }
        return ExitStatus.ExitSuccess;
    }
}
