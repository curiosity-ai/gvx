// Go's os.Args for the runsc and gvisor_sentry executables.

namespace Gvx.Runsc;

/// <summary>Builds Go's os.Args: argv[0] as the kernel saw it, then the arguments.</summary>
internal static class GoArgv
{
    /// <summary>
    /// Returns argv[0] from /proc/self/cmdline (macOS: _NSGetArgv) followed by args. The .NET
    /// app host reports its managed assembly path as argument zero, but runsc
    /// re-executes itself and prints argv[0], so it needs the original.
    /// </summary>
    public static string[] Read(string[] args)
    {
        string argv0 = Environment.ProcessPath ?? "runsc";
        if (OperatingSystem.IsMacOS())
        {
            // No /proc on macOS: the C runtime keeps the original argv.
            return [Gvx.Interop.Posix.DarwinArgv0() ?? argv0, .. args];
        }
        if (!OperatingSystem.IsLinux())
        {
            return [argv0, .. args];
        }
        try
        {
            byte[] cmdline = File.ReadAllBytes("/proc/self/cmdline");
            int nul = Array.IndexOf(cmdline, (byte)0);
            if (nul > 0)
            {
                argv0 = System.Text.Encoding.UTF8.GetString(cmdline, 0, nul);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
        return [argv0, .. args];
    }
}
