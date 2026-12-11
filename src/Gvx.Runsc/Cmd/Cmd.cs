// Port of runsc/cmd/cmd.go (containerLoader), path.go (getwdOrDie), and
// pidfile.go (WritePidFile).

using Gvx.Errors;
using Gvx.Runsc.Container;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>
/// Loads the container named by the first argument once and caches it
/// (Go: containerLoader, embedded in commands that take a container ID).
/// </summary>
public sealed class ContainerLoader
{
    /// <summary>The loaded container, if any.</summary>
    public RunscContainer? CachedContainer { get; set; }

    /// <summary>Loads the container whose ID is f.Arg(0), or returns the cached one.</summary>
    public RunscContainer LoadContainer(Config conf, FlagSet f, LoadOpts loadOpts)
    {
        if (CachedContainer is not null)
        {
            return CachedContainer;
        }
        if (f.NArg() < 1)
        {
            f.Usage!();
            throw new RunscException("a container-id is required");
        }
        string id = f.Arg(0);
        RunscContainer cont = RunscContainer.Load(conf.RootDir, new FullID { ContainerID = id }, loadOpts);
        CachedContainer = cont;
        return cont;
    }
}

/// <summary>Package-level helpers of runsc/cmd.</summary>
public static partial class CmdFuncs
{
    /// <summary>Returns the working directory or exits with an error (Go: getwdOrDie).</summary>
    public static string GetwdOrDie()
    {
        try
        {
            return Directory.GetCurrentDirectory();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            RunscUtil.Fatalf($"getting current working directory: {e.Message}");
            throw;
        }
    }

    /// <summary>
    /// os.IsNotExist: true for os.ErrNotExist and for path and syscall
    /// errors carrying ENOENT. Like Go, it does not unwrap fmt.Errorf chains.
    /// </summary>
    public static bool IsNotExist(Exception? e) => e switch
    {
        GoNotExistException => true,
        GoPathError p => p.Err == Errno.ENOENT,
        GoSyscallError s => s.Err == Errno.ENOENT,
        _ => false,
    };

    /// <summary>
    /// Writes pid to path atomically, through a temporary file in the same
    /// directory. A path that is not a regular file (a FIFO, say) is
    /// written directly (Go: WritePidFile).
    /// </summary>
    public static void WritePidFile(string path, long pid)
    {
        byte[] pidStr = System.Text.Encoding.ASCII.GetBytes(pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Errno statErr = GoOs.TryStat(path, out GoFileInfo st);
        if (statErr == Errno.NOERRNO && (st.Mode & 0xf000) != 0x8000)
        {
            try
            {
                GoOs.WriteFile(path, pidStr, 0x1a4);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"failed to write pid file {path}: {e.Message}", e);
            }
            return;
        }
        if (statErr != Errno.NOERRNO && statErr != Errno.ENOENT)
        {
            throw new RunscException($"stat file {path} failed: stat {path}: {statErr.HostMessage()}");
        }
        string dir = GoPath.Dir(path);
        string tmp;
        GoFile tmpFile;
        try
        {
            (tmpFile, tmp) = CreateTemp(dir, "pid-tmp-");
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"failed to create temp pid file in dir {dir}: {e.Message}", e);
        }
        bool renamed = false;
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, (UnixFileMode)0x1a4);
            }
            tmpFile.Write(pidStr);
            tmpFile.Dispose();
            try
            {
                File.Move(tmp, path, overwrite: true);
            }
            catch (IOException e)
            {
                throw new RunscException($"failed to rename temp pid file {tmp} -> {path}: {e.Message}", e);
            }
            renamed = true;
        }
        finally
        {
            tmpFile.Dispose();
            if (!renamed)
            {
                File.Delete(tmp);
            }
        }
    }

    /// <summary>os.CreateTemp(dir, prefix + "*"): creates a new file with mode 0600.</summary>
    public static (GoFile File, string Name) CreateTemp(string dir, string prefix)
    {
        if (dir.Length == 0)
        {
            dir = Path.GetTempPath().TrimEnd('/');
        }
        for (int i = 0; ; i++)
        {
            string name = GoPath.Join(dir, prefix + ((uint)Random.Shared.Next()).ToString(System.Globalization.CultureInfo.InvariantCulture));
            try
            {
                return (GoOs.OpenFile(name, Gvx.Abi.Linux.O_RDWR | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_EXCL, 0x180), name);
            }
            catch (GoPathError e) when (e.Err == Errno.EEXIST && i < 10000)
            {
            }
        }
    }

    /// <summary>The exception for a call into a part of the runsc tree that is not ported yet.</summary>
    internal static NotImplementedException Unported(string what) => new($"{what} is not ported yet");
}
