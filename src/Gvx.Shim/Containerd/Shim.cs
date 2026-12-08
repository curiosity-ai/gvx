// The parts of containerd/v2 that the runsc shim uses beside its task
// service: pkg/namespaces (context.go), pkg/identifiers (validate.go), the
// event topics of core/runtime (events.go), the publisher interface of
// pkg/shim (shim.go), and pkg/shutdown (shutdown.go).

using System.Text.RegularExpressions;
using Google.Protobuf;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>Go: package namespaces.</summary>
public static class Namespaces
{
    /// <summary>The ttRPC metadata key of the namespace (Go: TTRPCHeader).</summary>
    public const string TTRPCHeader = "containerd-namespace-ttrpc";

    /// <summary>The namespace of ctx, which must be set and valid (Go: NamespaceRequired). Throws otherwise.</summary>
    public static string NamespaceRequired(ShimContext ctx)
    {
        string? ns = ctx.Namespace;
        if (string.IsNullOrEmpty(ns))
        {
            throw Errdefs.Wrap("namespace is required", Errdefs.ErrFailedPrecondition);
        }
        try
        {
            Identifiers.Validate(ns);
        }
        catch (RunscException e)
        {
            throw Errdefs.Wrap("namespace validation", e);
        }
        return ns;
    }
}

/// <summary>Go: package identifiers.</summary>
public static partial class Identifiers
{
    private const int MaxLength = 76;
    private const string Pattern = "^[A-Za-z0-9]+(?:[._-](?:[A-Za-z0-9]+))*$";

    [GeneratedRegex(Pattern)]
    private static partial Regex IdentifierRe();

    /// <summary>Checks a containerd identifier (Go: Validate). Throws an invalid argument error.</summary>
    public static void Validate(string s)
    {
        if (s.Length == 0)
        {
            throw Errdefs.Wrap("identifier must not be empty", Errdefs.ErrInvalidArgument);
        }
        if (System.Text.Encoding.UTF8.GetByteCount(s) > MaxLength)
        {
            throw Errdefs.Wrap($"identifier {GoText.Quote(s)} greater than maximum length ({MaxLength} characters)", Errdefs.ErrInvalidArgument);
        }
        if (!IdentifierRe().IsMatch(s) || s.EndsWith('\n'))
        {
            throw Errdefs.Wrap($"identifier {GoText.Quote(s)} must match {Pattern}", Errdefs.ErrInvalidArgument);
        }
    }
}

/// <summary>Event topics (Go: core/runtime's Task*EventTopic constants).</summary>
public static class Topics
{
    public const string TaskCreate = "/tasks/create";
    public const string TaskStart = "/tasks/start";
    public const string TaskOOM = "/tasks/oom";
    public const string TaskExit = "/tasks/exit";
    public const string TaskDelete = "/tasks/delete";
    public const string TaskExecAdded = "/tasks/exec-added";
    public const string TaskExecStarted = "/tasks/exec-started";
    public const string TaskPaused = "/tasks/paused";
    public const string TaskResumed = "/tasks/resumed";
    public const string TaskCheckpointed = "/tasks/checkpointed";
    public const string TaskUnknown = "/runtime/task-unknown";
}

/// <summary>Publishes events to containerd (Go: shim.Publisher).</summary>
public interface IPublisher
{
    /// <summary>Publishes event on topic. Throws on failure.</summary>
    void Publish(ShimContext ctx, string topic, IMessage evt);

    /// <summary>Stops the publisher.</summary>
    void Close();
}

/// <summary>Coordinates shim shutdown (Go: shutdown.Service).</summary>
public interface IShutdownService
{
    /// <summary>Starts the shutdown.</summary>
    void Shutdown();

    /// <summary>Adds a callback that runs on shutdown; its exception becomes the context error.</summary>
    void RegisterCallback(Func<ShimContext, Exception?> fn);

    /// <summary>Canceled once every callback has run (Go: Done).</summary>
    CancellationToken Done { get; }
}

/// <summary>Go: shutdown.WithShutdown's service.</summary>
public sealed class ShutdownService : IShutdownService
{
    private readonly Lock _mu = new();
    private readonly List<Func<ShimContext, Exception?>> _callbacks = [];
    private readonly CancellationTokenSource _done = new();
    private readonly ShimContext _ctx;
    private int _once;

    /// <summary>Go: WithShutdown: the service and a context that ends when shutdown completes.</summary>
    public ShutdownService(ShimContext parent, out ShimContext ctx)
    {
        _ctx = ShimContext.WithCancel(parent);
        ctx = _ctx;
    }

    /// <summary>The first callback error, after shutdown.</summary>
    public Exception? Err { get; private set; }

    public CancellationToken Done => _done.Token;

    public void RegisterCallback(Func<ShimContext, Exception?> fn)
    {
        lock (_mu)
        {
            _callbacks.Add(fn);
        }
    }

    public void Shutdown()
    {
        if (Interlocked.Exchange(ref _once, 1) != 0)
        {
            return;
        }
        var t = new Thread(() =>
        {
            Func<ShimContext, Exception?>[] fns;
            lock (_mu)
            {
                fns = [.. _callbacks];
            }
            foreach (Func<ShimContext, Exception?> fn in fns)
            {
                Exception? e = fn(_ctx);
                Err ??= e;
            }
            _ctx.Cancel();
            _done.Cancel();
        })
        { IsBackground = true, Name = "shim-shutdown" };
        t.Start();
    }
}
