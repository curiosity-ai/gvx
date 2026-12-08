// Placeholder of the sub-block layer while the engine is ported.

using Gvx.Abi;
using Gvx.Sentry.Memmap;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap;

internal interface IBlockHost
{
}

internal sealed class SubprocessBlockHost(Subprocess s) : IBlockHost
{
    public Subprocess S { get; } = s;
}

internal readonly record struct OwnedBlock(IFile F, FileRange Fr, byte Spare)
{
    public void Release()
    {
    }
}

internal sealed class SubBlockLayer(IBlockHost host)
{
    public const ulong BlockSize = 0x4000;

    public IBlockHost Host { get; } = host;

    public static bool Enabled() => false;

    public static Exception? CheckHost() => null;

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit) => null;

    public void Unmap(Addr addr, ulong length)
    {
    }

    public void Adopt(ulong addr, IFile f, FileRange fr, byte spare)
    {
    }

    public void Release(AddrRange ar)
    {
    }

    public void Reset()
    {
    }
}

internal sealed partial class Subprocess
{
    public void BeforeSubBlockSwitch(TaskContext ctx, SystrapContext c, IMemoryManager mm)
    {
    }

    public bool ResolveSubBlockFault(SystrapContext c, Amd64Context ac, ref SignalInfo si, ref AccessType at) => false;
}
