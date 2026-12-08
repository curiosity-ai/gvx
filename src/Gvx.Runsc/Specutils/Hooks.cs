// Port of runsc/specutils/hooks.go.
//
// Go starts the hook with exec.Cmd{Path, Args}, so Args[0] becomes argv[0].
// .NET's Process always passes the program path as argv[0]; see
// docs/port/divergences.md.

using System.ComponentModel;
using System.Diagnostics;
using HostProcess = System.Diagnostics.Process;
using Gvx.Errors;
using Gvx.Specs;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    /// <summary>Executes the hooks, logging each failure and moving on.</summary>
    public static void ExecuteHooksBestEffort(List<Hook>? hooks, SpecState s)
    {
        foreach (Hook h in hooks ?? [])
        {
            if (ExecuteHook(h, s) is { } err)
            {
                Log.Warningf($"Failure to execute hook {GoSyntax.VPtr(h, names: true)[1..]}, err: {err.Message}");
            }
        }
    }

    /// <summary>Executes the hooks in order and throws for the first failure.</summary>
    public static void ExecuteHooks(List<Hook>? hooks, SpecState s)
    {
        foreach (Hook h in hooks ?? [])
        {
            if (ExecuteHook(h, s) is { } err)
            {
                throw err;
            }
        }
    }

    /// <summary>Runs one hook with the state as JSON on stdin. Returns the error, or null.</summary>
    public static Exception? ExecuteHook(Hook h, SpecState s)
    {
        Log.Debugf($"Executing hook {GoSyntax.VPtr(h, names: true)[1..]}, state: {GoSyntax.VPtr(s, names: true)[1..]}");
        if (GoText.TrimSpace(h.Path).Length == 0)
        {
            return new RunscException("empty path for hook");
        }
        if (!GoPath.IsAbs(h.Path))
        {
            return new RunscException($"path for hook is not absolute: {GoText.Quote(h.Path)}");
        }

        // Don't invoke nvidia-container-runtime-hook at prestart: it does not
        // understand gVisor's split between sentry and application filesystems.
        if (h.Path.EndsWith("/nvidia-container-runtime-hook", StringComparison.Ordinal))
        {
            Log.Infof($"Skipping nvidia-container-runtime-hook");
            return null;
        }

        // Don't invoke nvidia-cdi-hook's disable-device-node-modification
        // command; nvproxy.Register applies the same override.
        if (h.Path.EndsWith("/nvidia-cdi-hook", StringComparison.Ordinal) && (h.Args?.Contains("disable-device-node-modification") ?? false))
        {
            Log.Infof($"Skipping nvidia-cdi-hook's disable-device-node-modification command");
            return null;
        }

        byte[] b = SpecJson.Marshal(s);
        var psi = new ProcessStartInfo(h.Path)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        if (h.Args is { Count: > 1 })
        {
            foreach (string a in h.Args.Skip(1))
            {
                psi.ArgumentList.Add(a);
            }
        }
        if (h.Env is not null)
        {
            psi.Environment.Clear();
            foreach (string e in h.Env)
            {
                int eq = e.IndexOf('=');
                if (eq > 0)
                {
                    psi.Environment[e[..eq]] = e[(eq + 1)..];
                }
            }
        }
        HostProcess cmd;
        try
        {
            cmd = HostProcess.Start(psi)!;
        }
        catch (Win32Exception e)
        {
            return new RunscException($"fork/exec {h.Path}: {((Errno)e.NativeErrorCode).SyscallMessage()}", e);
        }
        using (cmd)
        {
            Task<string> stdout = cmd.StandardOutput.ReadToEndAsync();
            Task<string> stderr = cmd.StandardError.ReadToEndAsync();
            try
            {
                cmd.StandardInput.BaseStream.Write(b);
                cmd.StandardInput.Close();
            }
            catch (IOException)
            {
                // Go ignores a hook that does not read its stdin.
            }
            bool exited = h.Timeout is null ? WaitForever(cmd) : cmd.WaitForExit(TimeSpan.FromSeconds(h.Timeout.Value));
            if (!exited)
            {
                cmd.Kill();
                cmd.WaitForExit();
                return new RunscException($"timeout executing hook {GoText.Quote(h.Path)}\nstdout: {stdout.Result}\nstderr: {stderr.Result}");
            }
            if (cmd.ExitCode != 0)
            {
                return new RunscException($"failure executing hook {GoText.Quote(h.Path)}, err: exit status {cmd.ExitCode}\nstdout: {stdout.Result}\nstderr: {stderr.Result}");
            }
        }
        Log.Debugf($"Execute hook {GoText.Quote(h.Path)} success!");
        return null;
    }

    private static bool WaitForever(HostProcess p)
    {
        p.WaitForExit();
        return true;
    }
}
