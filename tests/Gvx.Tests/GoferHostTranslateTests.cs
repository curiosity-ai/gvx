// Pins the gofer client's translations of host-FD mappings to the end of the
// file on hosts where safecopy cannot recover from SIGBUS
// (src/Gvx.Sentry/Fsimpl/Gofer/RegularFile.cs, TranslateHostFDToEOF), a
// divergence from pkg/sentry/fsimpl/gofer/regular_file.go. Go translates the
// whole optional range and lets safecopy stop a copy-on-write copy at the
// first page past the end of the file, which raises SIGBUS. Without fault
// recovery the C# Sentry died with SIGBUS when musl's loader zeroed the tail
// of a library's data segment (the alpine case of scripts/container-e2e.sh,
// `apk --version`). Where Gvx.Interop.SafecopyHost is installed the port
// translates as Go does, which the last goferclient golden script pins.

namespace Gvx.Tests;

public sealed class GoferHostTranslateTests
{
    [Fact]
    public void HostFDTranslationsStopAtTheEndOfTheFile()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Environment.SystemPageSize == 4096, "memfd-backed MemoryFile with 4 KiB pages");
        Assert.SkipWhen(Gvx.Interop.SafecopyHost.Enabled, "safecopy recovers from SIGBUS here; GoferClientGoldenTests pins Go's translations");
        using var gc = new GoferClientState();
        // A directfs mount gives the client a host FD to map; the file holds
        // 8197 bytes, so its last page is 0x2000-0x3000.
        foreach (string line in (string[])["newgc 8589934592", "mkdir /h 0755", "dmount /h t -", "open f /h/hfile rdwr 0", "pwbytes f 8192 5 e", "mmap m1 f ms1 0x10000 0x4000 0 0"])
        {
            string got = gc.Run(line);
            Assert.True(got.StartsWith("ok", StringComparison.Ordinal), $"{line} => {got}");
        }
        // The optional range stops at the page-rounded size.
        Assert.Equal("ok [0x0-0x3000@0x0:rwx]", gc.Run("translate m1 0 0x1000 0 0x4000"));
        Assert.Equal("ok [0x2000-0x3000@0x2000:rwx]", gc.Run("translate m1 0x2000 0x3000 0x2000 0x4000"));
        // A required range past the end is a bus error, with the part before
        // the end still translated.
        Assert.Equal("bus:EOF [0x0-0x3000@0x0:rwx]", gc.Run("translate m1 0x2000 0x4000 0x0 0x4000"));
        Assert.Equal("bus:EOF []", gc.Run("translate m1 0x3000 0x4000 0x0 0x4000"));
        // Growing the file moves the limit.
        Assert.StartsWith("ok", gc.Run("pwbytes f 12288 1 x"), StringComparison.Ordinal);
        Assert.Equal("ok [0x0-0x4000@0x0:rwx]", gc.Run("translate m1 0 0x1000 0 0x4000"));
    }
}
