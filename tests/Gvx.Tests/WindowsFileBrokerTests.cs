// Tests the portable registry of pkg/fd/broker_windows.go and pkg/abi's Host
// constant (abi_linux.go, abi_darwin.go, abi_windows.go all set Linux).

using Gvx.Abi;
using Gvx.Fd;

namespace Gvx.Tests;

public sealed class WindowsFileBrokerTests
{
    private sealed class FakeBroker : IWindowsFileBroker
    {
        public nint OpenAt(nint dir, string name, uint access, uint fileAttrs, uint disposition, uint options) => 0;

        public nint OpenWatchHandle(nint dir) => 0;

        public void RemoveAt(nint dir, string name, bool wantDir)
        {
        }

        public void SetTargetNameAt(nint oldDir, string oldName, nint newDir, string newName, uint access, uint flags, uint infoClass)
        {
        }

        public bool ExistsByID(nint root, ReadOnlySpan<byte> id) => false;

        public string FinalPathLeaf(nint dir, nint handle) => "";
    }

    [Fact]
    public void FirstInstallWins()
    {
        // No test or production path installs a broker, so the registry starts empty.
        Assert.Null(WindowsFileBroker.Active);
        WindowsFileBroker.Install(null);
        Assert.Null(WindowsFileBroker.Active);
        var first = new FakeBroker();
        WindowsFileBroker.Install(first);
        WindowsFileBroker.Install(new FakeBroker());
        Assert.Same(first, WindowsFileBroker.Active);
    }

    [Fact]
    public void BinderRunsAndIgnoresErrors()
    {
        int calls = 0;
        WindowsFileBroker.RegisterThreadBinder(null);
        WindowsFileBroker.RegisterThreadBinder(() =>
        {
            calls++;
            throw new IOException("bind failed");
        });
        WindowsFileBroker.RegisterThreadBinder(() => calls += 100);
        WindowsFileBroker.BindThreadIfLocked();
        Assert.Equal(1, calls);
    }

    [Fact]
    public void HostAbiIsLinuxOnEveryHost() => Assert.Equal("linux", Gvx.Abi.Abi.Host.GoString());
}
