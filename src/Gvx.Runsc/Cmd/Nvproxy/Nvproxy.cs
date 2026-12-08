// Port of runsc/cmd/nvproxy: the "nvproxy" command and its
// list-supported-drivers subcommand.

using System.Text;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using OciSpec = Gvx.Specs.Spec;

namespace Gvx.Runsc.Cmd.Nvproxy;

/// <summary>Implements the "nvproxy" command (Go: nvproxy.Nvproxy).</summary>
public class Nvproxy : ISubCommand
{
    /// <summary>Lists the supported driver versions; null when nvproxy is not linked in.</summary>
    public Func<List<DriverVersion>>? SupportedDrivers { get; set; }

    public string Name() => "nvproxy";

    public string Synopsis() => "shows information about nvproxy support";

    public string Usage()
    {
        var buf = new StringWriter(new StringBuilder("Usage: nvproxy <flags> <subcommand> <subcommand args>\n\n"));
        Commander cdr = CreateCommander(new FlagSet("", ErrorHandling.ContinueOnError));
        cdr.VisitGroups(grp => cdr.ExplainGroup(buf, grp));
        return buf.ToString();
    }

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public virtual ExitStatus Execute(FlagSet f, params object?[] args) => CreateCommander(f).Execute(args);

    private Commander CreateCommander(FlagSet f)
    {
        var cdr = new Commander(f, "nvproxy");
        cdr.Register(cdr.HelpCommand(), "");
        cdr.Register(cdr.FlagsCommand(), "");
        cdr.Register(new ListSupportedDrivers(SupportedDrivers), "");
        return cdr;
    }

    private sealed class ListSupportedDrivers(Func<List<DriverVersion>>? supportedDrivers) : ICommand
    {
        public string Name() => "list-supported-drivers";

        public string Synopsis() => "list all nvidia driver versions supported by nvproxy";

        public string Usage() => "list-supported-drivers - list all nvidia driver versions supported by nvproxy\n";

        public void SetFlags(FlagSet f)
        {
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 0)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            if (supportedDrivers is null)
            {
                GoProcess.Stderr.Write("nvproxy is not linked into this binary\n");
                return ExitStatus.ExitFailure;
            }
            var sb = new StringBuilder();
            foreach (DriverVersion d in supportedDrivers())
            {
                sb.Append(d.ToString()).Append('\n');
            }
            GoProcess.Stdout.Write(sb.ToString());
            return ExitStatus.ExitSuccess;
        }
    }
}
