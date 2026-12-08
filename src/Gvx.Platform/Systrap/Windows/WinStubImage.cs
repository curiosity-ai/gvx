// Port of pkg/sentry/platform/systrap/stubimage_windows.go: the minimal PE
// image that the stubs run instead of the Sentry executable. The stub host
// writes it to the temporary directory, locks it with a read handle, checks
// that nobody replaced it, and deletes it on close.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>A locked stub image file (Go: stubImage).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubImageFile
{
    /// <summary>The prefix of the image names (Go: stubImageNamePrefix).</summary>
    public const string NamePrefix = "gvx-stub-";

    // The age after which a sweep deletes an image that a crashed host left.
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(10);

    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint CreateNew = 1;
    private const uint OpenExisting = 3;
    private const uint FileShareRead = 1;
    private const uint FileAttributeNormal = 0x80;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileAttributeReparsePoint = 0x400;

    public string Path { get; private set; } = "";

    private nint _file;

    /// <summary>The PE machine of the host (Go: stubImageMachine).</summary>
    public static ushort Machine => RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? StubImage.PEMachineARM64 : StubImage.PEMachineAMD64;

    /// <summary>Writes, locks, and verifies a stub image in dir (Go: createStubImage).</summary>
    public static StubImageFile Create(string dir)
    {
        Sweep(dir);
        byte[] tag = RandomNumberGenerator.GetBytes(8);
        string path = System.IO.Path.Combine(dir, $"{NamePrefix}{Environment.ProcessId}-{Convert.ToHexStringLower(tag)}.exe");
        byte[] want = StubImage.Build(Machine);
        nint sd = ImageSecurity();
        int err;
        nint w;
        try
        {
            err = Nt.CreateFile(path, GenericWrite, 0, sd, CreateNew, FileAttributeNormal | FileFlagOpenReparsePoint, out w);
        }
        finally
        {
            Nt.Free(sd);
        }
        if (err != 0)
        {
            throw WinErrors.Wrap("create the stub image", new Win32Error(err));
        }
        int werr = Win32.Write(w, want, out _);
        Nt.ByHandleFileInformation written = default;
        if (werr == 0)
        {
            werr = Nt.GetFileInformationByHandle(w, out written);
        }
        int cerr = Win32.Close(w);
        if (werr == 0)
        {
            werr = cerr;
        }
        if (werr != 0)
        {
            Nt.DeleteFile(path);
            throw WinErrors.Wrap("write the stub image", new Win32Error(werr));
        }
        err = Nt.CreateFile(path, GenericRead, FileShareRead, 0, OpenExisting, FileAttributeNormal | FileFlagOpenReparsePoint, out nint r);
        if (err != 0)
        {
            Nt.DeleteFile(path);
            throw WinErrors.Wrap("lock the stub image", new Win32Error(err));
        }
        var img = new StubImageFile { _file = r };
        try
        {
            img.Verify(written, want);
            err = Nt.FinalPathName(r, out string canonical);
            if (err != 0)
            {
                throw WinErrors.Wrap("resolve the stub image path", new Win32Error(err));
            }
            img.Path = canonical.StartsWith(@"\\?\", StringComparison.Ordinal) ? canonical[4..] : canonical;
            return img;
        }
        catch (Exception)
        {
            img._file = 0;
            Win32.Close(r);
            Nt.DeleteFile(path);
            throw;
        }
    }

    // stubImageSecurity grants the user and SYSTEM full access and everyone read and execute (Go: stubImageSecurity).
    private static nint ImageSecurity()
    {
        int err = Nt.OpenProcessToken(0x0008, out nint tok); // TOKEN_QUERY
        if (err != 0)
        {
            throw WinErrors.Wrap("read the user of the host", new Win32Error(err));
        }
        try
        {
            err = Nt.GetTokenInformation(tok, 1, out byte[] user);
            if (err != 0)
            {
                throw WinErrors.Wrap("read the user of the host", new Win32Error(err));
            }
            string sid = Nt.SidToString((nint)BitConverter.ToUInt64(user, 0));
            string sddl = "D:P(A;;FA;;;" + sid + ")(A;;FA;;;SY)(A;;FRFX;;;WD)(A;;FRFX;;;RC)";
            err = Nt.SecurityDescriptorFromString(sddl, out nint sd);
            if (err != 0)
            {
                throw WinErrors.Wrap("build the security descriptor of the stub image", new Win32Error(err));
            }
            return sd;
        }
        finally
        {
            Win32.Close(tok);
        }
    }

    // verify checks that the locked file is the file the host wrote (Go: verify).
    private void Verify(Nt.ByHandleFileInformation written, byte[] want)
    {
        int err = Nt.GetFileInformationByHandle(_file, out Nt.ByHandleFileInformation info);
        if (err != 0)
        {
            throw WinErrors.Wrap("query the stub image", new Win32Error(err));
        }
        if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
        {
            throw new Exception("the stub image is a reparse point");
        }
        if (info.VolumeSerialNumber != written.VolumeSerialNumber || info.FileIndexHigh != written.FileIndexHigh || info.FileIndexLow != written.FileIndexLow)
        {
            throw new Exception("another process replaced the stub image before the lock");
        }
        if (info.NumberOfLinks != 1)
        {
            throw new Exception($"the stub image has {info.NumberOfLinks} links");
        }
        byte[] got = new byte[want.Length + 1];
        err = Win32.Read(_file, got, out int n);
        if (err != 0)
        {
            throw WinErrors.Wrap("read the stub image", new Win32Error(err));
        }
        if (!got.AsSpan(0, n).SequenceEqual(want))
        {
            throw new Exception("another process changed the stub image before the lock");
        }
    }

    /// <summary>Closes and deletes the image (Go: close).</summary>
    public void Close()
    {
        if (_file == 0)
        {
            return;
        }
        Win32.Close(_file);
        _file = 0;
        Nt.DeleteFile(Path);
    }

    // sweepStubImages deletes the images that hosts left more than ten minutes ago (Go: sweepStubImages).
    private static void Sweep(string dir)
    {
        long cutoff = DateTime.UtcNow.Add(-MaxAge).ToFileTimeUtc();
        foreach ((string name, ulong lastWrite) in Nt.FindFiles(System.IO.Path.Combine(dir, NamePrefix + "*.exe")))
        {
            if ((long)lastWrite < cutoff)
            {
                Nt.DeleteFile(System.IO.Path.Combine(dir, name));
            }
        }
    }
}
