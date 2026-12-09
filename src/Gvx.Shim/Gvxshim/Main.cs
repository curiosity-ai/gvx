// Ports internal/gvxshim/main.go: the containerd-shim-gvx-v2 command line
// (start, serve, delete), its flags, and its diagnostics.

using System.Text;
using Google.Protobuf;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>The entry point of containerd-shim-gvx-v2 (Go: gvxshim.Main).</summary>
public static class ShimMain
{
    /// <summary>diagnosticTimeout bounds one write of a failure reason to standard error.</summary>
    public static readonly TimeSpan DiagnosticTimeout = TimeSpan.FromSeconds(1);

    // Keeps the serving lease reachable until the process exits.
    private static OwnedLock? s_retainedExitLease;

    /// <summary>Go: Main. Runs the command and exits the process.</summary>
    public static void Main(string[] args)
    {
        // .NET ignores SIGPIPE, as Go's signal.Ignore(syscall.SIGPIPE) asks.
        ProcessExit exit = OperatingSystem.IsWindows()
            ? Dispatch(args, (int)Win32Shim.StdHandle(-10), (int)Win32Shim.StdHandle(-11), (int)Win32Shim.StdHandle(-12))
            : Dispatch(args, 0, 1, 2);
        s_retainedExitLease = exit.RetainLease;
        Environment.Exit(exit.Code);
    }

    /// <summary>Go: dispatch. input, output, and diagnostics are descriptors.</summary>
    public static ProcessExit Dispatch(string[] args, int input, int output, int diagnostics)
    {
        var flags = new FlagSet("containerd-shim-gvx-v2", ErrorHandling.ContinueOnError);
        var usage = new StringWriter { NewLine = "\n" };
        flags.SetOutput(usage);
        var ns = new StringValue();
        var id = new StringValue();
        var address = new StringValue();
        var bundle = new StringValue();
        var timeout = new DurationValue();
        var debug = new BoolValue();
        var publishBinary = new StringValue();
        var version = new BoolValue();
        flags.StringVar(ns, "namespace", "", "containerd namespace");
        flags.StringVar(id, "id", "", "control instance ID");
        flags.StringVar(address, "address", "", "local containerd address");
        flags.StringVar(bundle, "bundle", "", "containerd bundle directory");
        flags.DurationVar(timeout, "timeout", 5_000_000_000, "lifecycle and drain timeout");
        flags.BoolVar(debug, "debug", false, "accept containerd debug mode");
        flags.StringVar(publishBinary, "publish-binary", "", "accept the legacy publisher path");
        flags.BoolVar(version, "v", false, "print version");
        Exception? parseError = flags.Parse(args);
        long duration = timeout.Value;
        if (duration <= 0)
        {
            duration = 5_000_000_000;
        }
        using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromTicks(duration / 100));
        if (parseError is not null)
        {
            if (parseError == Flag.ErrHelp)
            {
                byte[] text = Encoding.UTF8.GetBytes(usage.ToString());
                Exception? err = Platform.Try(() => BoundedStream.Run(ctx, output, "/dev/stdout", s => s.Write(text)));
                return err is null ? new ProcessExit() : CommandFailure(ctx, diagnostics, err);
            }
            return CommandFailure(ctx, diagnostics, parseError);
        }
        if (timeout.Value <= 0)
        {
            return CommandFailure(ctx, diagnostics, ShimErrors.PositiveTimeout);
        }
        TimeSpan lifecycle = TimeSpan.FromTicks(timeout.Value / 100);
        if (version.Value)
        {
            byte[] text = Encoding.UTF8.GetBytes("containerd-shim-gvx-v2 " + Service.ControlVersion + " (control-only; Task v3; JSON bootstrap v3)\n");
            Exception? err = Platform.Try(() => BoundedStream.Run(ctx, output, "/dev/stdout", s => s.Write(text)));
            return err is null ? new ProcessExit() : CommandFailure(ctx, diagnostics, err);
        }
        if (flags.NArg() != 1)
        {
            return CommandFailure(ctx, diagnostics, ShimErrors.OneAction);
        }
        string action = flags.Arg(0);
        if (action != "start" && action != "serve" && action != "delete")
        {
            return CommandFailure(ctx, diagnostics, ShimErrors.UnsupportedAction);
        }
        if (action == "delete" && bundle.Value.Length == 0)
        {
            return CommandFailure(ctx, diagnostics, ShimErrors.ExplicitBundle);
        }
        if (action == "start" && Platform.Try(() => EmptyOptions(ctx, input)) is { } oe)
        {
            return CommandFailure(ctx, diagnostics, oe);
        }
        InstanceIdentity identity;
        try
        {
            identity = Identity(ns.Value, id.Value, address.Value, bundle.Value);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            return CommandFailure(ctx, diagnostics, e);
        }
        if (action == "serve")
        {
            ProcessExit exit = ShimLifecycle.ServeInstance(ctx, identity, lifecycle, input, output, out Exception? err);
            if (err is not null)
            {
                WriteCommandError(ctx, diagnostics, err);
                exit.Code = 1;
            }
            return exit;
        }
        if (action == "start")
        {
            if (Platform.Try(() => ShimLifecycle.StartInstance(ctx, identity, lifecycle, output, "/dev/stdout")) is { } se)
            {
                return CommandFailure(ctx, diagnostics, se);
            }
            return new ProcessExit();
        }
        DeleteAdmission admission;
        try
        {
            admission = ShimState.AdmitDelete(ctx, identity);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            return CommandFailure(ctx, diagnostics, e);
        }
        Exception? result = null;
        Containerd.Runtime.Task.V2.Proto.DeleteResponse? response = null;
        try
        {
            response = ShimState.DeleteInstance(ctx, admission);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            result = e;
        }
        result = Defer.Combine(result, admission.Close());
        if (result is null)
        {
            byte[] data = response!.ToByteArray();
            result = Platform.Try(() => BoundedStream.Run(ctx, output, "/dev/stdout", s => s.Write(data)));
        }
        if (result is not null)
        {
            return CommandFailure(ctx, diagnostics, result);
        }
        return new ProcessExit();
    }

    /// <summary>Go: commandOptions.identity.</summary>
    public static InstanceIdentity Identity(string ns, string id, string address, string bundle)
    {
        string owner = Platform.CurrentOwner();
        string normalized = Gvxshim.NormalizeContainerdAddress(address, Gvxshim.HostIsWindows);
        if (bundle.Length == 0)
        {
            bundle = Directory.GetCurrentDirectory();
        }
        bundle = Platform.CanonicalBundle(bundle);
        var identity = new InstanceIdentity { Owner = owner, ContainerdAddress = normalized, Namespace = ns, ID = id, Bundle = bundle };
        Gvxshim.ValidateIdentity(identity, Gvxshim.HostIsWindows);
        return identity;
    }

    private static ProcessExit CommandFailure(ShimContext ctx, int diagnostics, Exception err)
    {
        WriteCommandError(ctx, diagnostics, err);
        return new ProcessExit { Code = 1 };
    }

    /// <summary>Go: writeCommandError. An expired lifecycle deadline does not suppress the reason.</summary>
    public static void WriteCommandError(ShimContext ctx, int diagnostics, Exception err)
    {
        using ShimContext bounded = ShimContext.WithTimeout(ShimContext.Background, DiagnosticTimeout);
        byte[] text = Encoding.UTF8.GetBytes(err.Message + "\n");
        Platform.Try(() => BoundedStream.Run(bounded, diagnostics, "/dev/stderr", s => s.Write(text)));
    }

    /// <summary>Go: emptyOptions. Standard input must be empty.</summary>
    public static void EmptyOptions(ShimContext ctx, int input) => BoundedStream.Run(ctx, input, "/dev/stdin", s =>
    {
        Span<byte> one = stackalloc byte[1];
        int n = s.Read(one);
        if (n != 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsupportedOptions);
        }
    });
}
