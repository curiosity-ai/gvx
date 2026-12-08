// Port of runsc/donation/donation.go: tracks files given to a child process
// and the flags that tell the child their descriptor numbers.

using System.Globalization;

namespace Gvx.Runsc.Donation;

/// <summary>
/// The parts of an exec.Cmd that donation edits: the argument list and the
/// extra files the child inherits as descriptors 3 and up.
/// </summary>
public sealed partial class ExecCmd
{
    /// <summary>The program path.</summary>
    public string Path { get; set; } = "";

    /// <summary>The arguments, including argv[0].</summary>
    public List<string> Args { get; } = [];

    /// <summary>The files the child gets as descriptors 3, 4, and so on.</summary>
    public List<FileStream> ExtraFiles { get; } = [];
}

/// <summary>Tracks files to donate to a child process (Go: donation.Agency).</summary>
public sealed class Agency
{
    private readonly record struct Donated(string Flag, FileStream?[] Files);

    private List<Donated> _donations = [];
    private List<FileStream?> _closePending = [];

    /// <summary>Logs the files cmd donates, with their descriptor numbers.</summary>
    public static void LogDonations(ExecCmd cmd)
    {
        for (int i = 0; i < cmd.ExtraFiles.Count; i++)
        {
            Log.Debugf($"Donating FD {i + 3}: {GoText.Quote(cmd.ExtraFiles[i].Name)}");
        }
    }

    /// <summary>Donates files under flag. A null file becomes descriptor -1.</summary>
    public void Donate(string flag, params FileStream?[] files) => _donations.Add(new Donated(flag, files));

    /// <summary>Donates files and closes them in Close.</summary>
    public void DonateAndClose(string flag, params FileStream?[] files)
    {
        Donate(flag, files);
        _closePending.AddRange(files);
    }

    /// <summary>Opens a log file with Log.OpenFile and donates it. An empty pattern does nothing.</summary>
    public void DonateLogFile(string flag, string logPattern, FileMode mode, FileAccess access, ILogFileOpts opts)
    {
        if (logPattern.Length == 0)
        {
            return;
        }
        DonateAndClose(flag, Log.OpenFile(logPattern, mode, access, opts));
    }

    /// <summary>
    /// Opens a log file with Go's open flags (log.OpenFile) and donates it.
    /// An empty pattern does nothing. Throws with Go's error text.
    /// </summary>
    public void DonateLogFile(string flag, string logPattern, int flags, ILogFileOpts opts)
    {
        if (logPattern.Length == 0)
        {
            return;
        }
        DonateAndClose(flag, GoOs.OpenLogFile(logPattern, flags, opts));
    }

    /// <summary>Opens a debug log file with OpenDebugLogFile and donates it. An empty pattern does nothing.</summary>
    public void DonateDebugLogFile(string flag, string logPattern, ILogFileOpts opts)
    {
        if (logPattern.Length == 0)
        {
            return;
        }
        DonateAndClose(flag, Specutils.Specutils.OpenDebugLogFile(logPattern, opts));
    }

    /// <summary>
    /// Adds the donated files to cmd and a --flag=fd argument for each,
    /// numbering from nextFD. Returns the next free number.
    /// </summary>
    public int Transfer(ExecCmd cmd, int nextFD)
    {
        foreach (Donated d in _donations)
        {
            foreach (FileStream? file in d.Files)
            {
                int fd = -1;
                if (file is not null)
                {
                    cmd.ExtraFiles.Add(file);
                    fd = nextFD;
                    nextFD++;
                }
                cmd.Args.Add($"--{d.Flag}={fd.ToString(CultureInfo.InvariantCulture)}");
            }
        }
        _donations = [];
        return nextFD;
    }

    /// <summary>
    /// Donates files under --pass-fd=donated:target arguments, in the
    /// dictionary's order. Returns the next free number.
    /// </summary>
    public static int DonateAndTransferCustomFiles(ExecCmd cmd, int nextFD, IReadOnlyDictionary<int, FileStream> files)
    {
        foreach ((int fd, FileStream file) in files)
        {
            cmd.Args.Add($"--pass-fd={nextFD.ToString(CultureInfo.InvariantCulture)}:{fd.ToString(CultureInfo.InvariantCulture)}");
            cmd.ExtraFiles.Add(file);
            nextFD++;
        }
        return nextFD;
    }

    /// <summary>Closes the files donated with DonateAndClose.</summary>
    public void Close()
    {
        foreach (FileStream? file in _closePending)
        {
            file?.Dispose();
        }
        _closePending = [];
    }
}
