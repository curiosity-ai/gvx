// Temporary registrations of the commands that are not ported yet.

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    private static Command Pending(string name) => new(name, [], "", [], (_, _, s) =>
    {
        Fprintf(s.Stderr, $"rungvx {name}: not ported to C# yet\n");
        return 1;
    });

    private static Command CheckpointCommand() => Pending("checkpoint");

    private static IEnumerable<Command> CpCommands() => [Pending("cp"), Pending("export")];

    private static Command MountCommand() => Pending("mount");

    private static Command NetPolicyCommand() => Pending("net-policy");

    private static IEnumerable<Command> PortCommands() => [Pending("port"), Pending("port-forward")];

    private static Command RestoreCommand() => Pending("restore");

    private static IEnumerable<Command> SystemCommands() => [Pending("system"), Pending("info")];

    private static Command VolumeCommand() => Pending("volume");

    internal static Gvx.Netbackend.NATPolicyConfig ReadNATPolicyFile(string path) => throw new RungvxException("not ported: " + path);
}
