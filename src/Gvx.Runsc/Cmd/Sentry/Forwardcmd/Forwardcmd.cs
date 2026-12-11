// Port of runsc/cmd/sentry/forwardcmd: commands that run in the Sentry
// binary and that runsc forwards to it (metric_metadata.go, statefile.go,
// symbolize.go, syscalls.go).

using System.Text;
using Gvx.Errors;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using OciSpec = Gvx.Specs.Spec;
using PrettyPkg = Gvx.State.Pretty.Pretty;
using StateException = Gvx.State.StateException;
using VerifiableStream = Gvx.Compressio.VerifiableStream;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using MetricPkg = Gvx.Metric.Metric;
using MetricRegistration = Gvx.Metric.Proto.MetricRegistration;
using SentryapiPkg = Gvx.Runsc.Boot.Sentryapi.Sentryapi;
using StatefilePkg = Gvx.State.Statefile.Statefile;

namespace Gvx.Runsc.Cmd.Sentry.Forwardcmd;

/// <summary>Implements the "metric-metadata" command (Go: forwardcmd.MetricMetadata).</summary>
public class MetricMetadata : ISubCommand
{
    public string Name() => "metric-metadata";

    public string Synopsis() => "export metric metadata of metrics registered in this build, in text proto format";

    public string Usage() => "metric-metadata";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public virtual ExitStatus Execute(FlagSet f, params object?[] args)
    {
        // Go creates the Sentry's metrics in package init.
        Gvx.Runsc.Boot.BootRegistry.Register();
        if (MetricPkg.Initialize() is { } err)
        {
            RunscUtil.Fatalf($"Cannot initialize metrics: {err.Message}");
        }
        if (MetricPkg.GetMetricRegistration(out MetricRegistration? registration) is { } rerr)
        {
            RunscUtil.Fatalf($"Cannot get metric registration data: {rerr.Message}");
        }
        // Go: fmt.Println(prototext.MarshalOptions{Multiline: true, EmitASCII: true}.Format(registration)).
        GoProcess.Stdout.Write(Gvx.Proto.ProtoText.Marshal(registration!, "  ", emitAscii: true) + "\n");
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "statefile" command (Go: forwardcmd.Statefile).</summary>
public class Statefile : ISubCommand
{
    private readonly BoolValue _list = new();
    private readonly StringValue _get = new();
    private readonly BoolValue _bitmask = new();
    private readonly StringValue _key = new();
    private readonly StringValue _output = new();
    private readonly BoolValue _html = new();

    public string Name() => "statefile";

    public string Synopsis() => "shows information about a statefile";

    public string Usage() => "statefile [flags] <statefile>\n";

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_list, "list", false, "lists the metadata in the statefile.");
        f.StringVar(_get, "get", "", "extracts the given metadata key.");
        f.BoolVar(_bitmask, "bitmask", false, $"when used with -get {SentryapiPkg.CPUFeaturesKey}, outputs CPU features as comma-separated hex uint32 block bitmasks.");
        f.StringVar(_key, "key", "", "the integrity key for the file.");
        f.StringVar(_output, "output", "", "target to write the result.");
        f.BoolVar(_html, "html", false, "outputs in HTML format.");
    }

    /// <summary>Reports whether the command reads only the metadata, which runsc can do itself.</summary>
    public bool MetadataOnly() => _list.Value || _get.Value.Length != 0 || _bitmask.Value;

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public virtual ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (_list.Value && _get.Value.Length != 0)
        {
            return RunscUtil.Errorf("error: can't specify -list and -get simultaneously.");
        }
        if (_bitmask.Value && _get.Value != SentryapiPkg.CPUFeaturesKey)
        {
            return RunscUtil.Errorf($"error: -bitmask requires -get {SentryapiPkg.CPUFeaturesKey}.");
        }
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        byte[] input;
        try
        {
            input = GoOs.ReadFile(f.Arg(0));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"error opening input: {e.Message}");
        }
        if (_output.Value.Length == 0)
        {
            try
            {
                string text = WriteTo(input);
                GoProcess.Stdout.Write(text);
            }
            catch (StatefileOutputException e)
            {
                GoProcess.Stdout.Write(e.Partial);
                return RunscUtil.Errorf(e.Message);
            }
            return ExitStatus.ExitSuccess;
        }
        Errno se = StatefileOutput.Stat(f.Arg(0), out StatefileStat inStat);
        if (se != Errno.NOERRNO)
        {
            return RunscUtil.Errorf($"error statting input: {se.HostMessage()}");
        }
        string? err = StatefileOutput.Write(_output.Value, inStat, outFile =>
        {
            string text;
            string? failure = null;
            try
            {
                text = WriteTo(input);
            }
            catch (StatefileOutputException e)
            {
                (text, failure) = (e.Partial, e.Message);
            }
            try
            {
                outFile.Write(Encoding.UTF8.GetBytes(text));
            }
            catch (IOException e)
            {
                return $"error writing output: {e.Message}";
            }
            return failure;
        });
        return err is null ? ExitStatus.ExitSuccess : RunscUtil.Errorf(err);
    }

    private sealed class StatefileOutputException(string message, string partial) : Exception(message)
    {
        public string Partial { get; } = partial;
    }

    // Prints the whole state file (Go: writeTo without -list and -get).
    private string PrintState(byte[] input, byte[]? key)
    {
        using var ms = new MemoryStream(input);
        VerifiableStream rc;
        try
        {
            rc = StatefilePkg.NewReader(ms, key, out _);
        }
        catch (Exception e) when (e is IOException or RunscException or InvalidDataException or StateException)
        {
            throw new StatefileOutputException($"error parsing statefile: {e.Message}", "");
        }
        var sw = new StringWriter { NewLine = "\n" };
        using (rc)
        {
            if (_html.Value)
            {
                sw.Write("<html><body>\n");
            }
            try
            {
                if (_html.Value)
                {
                    PrettyPkg.PrintHtml(sw, rc);
                }
                else
                {
                    PrettyPkg.PrintText(sw, rc);
                }
            }
            catch (Exception e) when (e is IOException or InvalidDataException or StateException)
            {
                throw new StatefileOutputException($"error printing state: {e.Message}", sw.ToString());
            }
            try
            {
                rc.Verify();
            }
            catch (Exception e) when (e is IOException or InvalidDataException or StateException)
            {
                throw new StatefileOutputException($"error verifying statefile: {e.Message}", sw.ToString());
            }
            if (_html.Value)
            {
                sw.Write("</body></html>\n");
            }
        }
        return sw.ToString();
    }

    // Writes the metadata listing or one value (Go: writeTo for -list and -get).
    private string WriteTo(byte[] input)
    {
        byte[]? key = _key.Value.Length != 0 ? Encoding.UTF8.GetBytes(_key.Value) : null;
        if (!_list.Value && _get.Value.Length == 0)
        {
            return PrintState(input, key);
        }
        Dictionary<string, string> metadata;
        try
        {
            using var ms = new MemoryStream(input);
            metadata = StatefilePkg.Metadata(ms, key) ?? [];
        }
        catch (Exception e) when (e is IOException or RunscException or InvalidDataException)
        {
            throw new StatefileOutputException($"error reading metadata: {e.Message}", "");
        }
        var sb = new StringBuilder();
        if (_get.Value.Length != 0)
        {
            if (!metadata.TryGetValue(_get.Value, out string? val))
            {
                throw new StatefileOutputException($"metadata key {_get.Value}: not found", "");
            }
            if (_bitmask.Value)
            {
                string mask;
                Exception? err;
                if (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64)
                {
                    mask = Gvx.Cpuid.Arm64.Cpuid.FeatureMaskStringFromNames(val.Split(','), out err);
                }
                else
                {
                    mask = Gvx.Cpuid.Amd64.Cpuid.FeatureMaskStringFromNames(val.Split(','), out err);
                }
                if (err is not null)
                {
                    throw new StatefileOutputException($"error converting {_get.Value} to bitmask: {err.Message}", "");
                }
                val = mask;
            }
            if (_html.Value)
            {
                val = System.Net.WebUtility.HtmlEncode(val);
                sb.Append("<html><body>\n");
            }
            sb.Append(val).Append('\n');
            if (_html.Value)
            {
                sb.Append("</body></html>\n");
            }
            return sb.ToString();
        }
        if (_html.Value)
        {
            sb.Append("<html><body>\n <ul>\n");
        }
        // Go lists the keys in map order; the port sorts them, one of Go's outcomes.
        foreach (string k in metadata.Keys.Order(StringComparer.Ordinal))
        {
            sb.Append(_html.Value ? $"  <li>{GoHtmlEscape(k)}</li>\n" : k + "\n");
        }
        if (_html.Value)
        {
            sb.Append(" </ul>\n</body></html>\n");
        }
        return sb.ToString();
    }

    /// <summary>html.EscapeString: escapes &lt;, &gt;, &amp;, ', and ".</summary>
    internal static string GoHtmlEscape(string s) =>
        s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal)
         .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
         .Replace("\"", "&#34;", StringComparison.Ordinal);
}

/// <summary>Implements the "symbolize" command (Go: forwardcmd.Symbolize).</summary>
public class Symbolize : ISubCommand
{
    private readonly BoolValue _dumpAll = new();

    public string Name() => "symbolize";

    public string Synopsis() => "Convert synthetic instruction pointers from kcov into positions in the gVisor source code. Only used when Go coverage is enabled.";

    public string Usage() => "symbolize - converts synthetic instruction pointers into positions in the gVisor source code.\n";

    public void SetFlags(FlagSet f) => f.BoolVar(_dumpAll, "all", false, "dump information on all coverage blocks along with their synthetic PCs");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public virtual ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        if (!Coverage.Available())
        {
            return RunscUtil.Errorf("symbolize can only be used when coverage is available.");
        }
        throw CmdFuncs.Unported("coverage symbolization (pkg/coverage)");
    }
}

/// <summary>The flags of the "syscalls" help topic (Go: forwardcmd.Syscalls).</summary>
public abstract class Syscalls : ICommand
{
    /// <summary>All OSes (Go: OSAll).</summary>
    public const string OSAll = "all";

    /// <summary>All architectures (Go: ArchAll).</summary>
    public const string ArchAll = "all";

    protected readonly StringValue FormatFlag = new();
    protected readonly StringValue OSFlag = new();
    protected readonly StringValue ArchFlag = new();
    protected readonly StringValue FilenameFlag = new();

    public string Name() => "syscalls";

    public string Synopsis() => "Print compatibility information for syscalls.";

    public string Usage() => "syscalls [options] - Print compatibility information for syscalls.\n";

    public void SetFlags(FlagSet f)
    {
        f.StringVar(FormatFlag, "format", "table", "Output format (table, csv, json).");
        f.StringVar(OSFlag, "os", OSAll, "The OS (e.g. linux)");
        f.StringVar(ArchFlag, "arch", ArchAll, "The CPU architecture (e.g. amd64).");
        f.StringVar(FilenameFlag, "filename", "", "Output filename (otherwise stdout).");
    }

    public abstract ExitStatus Execute(FlagSet f, params object?[] args);
}
