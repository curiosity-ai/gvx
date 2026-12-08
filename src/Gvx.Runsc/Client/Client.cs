// Port of runsc/client/client.go: a small library interface to runsc
// containers under one root directory.

using Gvx.Runsc.Container;
using Gvx.Specs;
using RunscConfig = Gvx.Runsc.Config;
using RunscContainer = Gvx.Runsc.Container.Container;

namespace Gvx.Runsc.Client;

/// <summary>Operates on the containers of one runsc root directory (Go: client.Client).</summary>
public sealed class Client
{
    private readonly RunscConfig _conf;

    private Client(RunscConfig conf) => _conf = conf;

    /// <summary>Creates a client for conf; a null conf or empty root uses the default root directory.</summary>
    public static Client New(RunscConfig? conf)
    {
        conf ??= new RunscConfig();
        if (conf.RootDir.Length == 0)
        {
            conf.RootDir = RunscConfig.DefaultRootDir();
        }
        return new Client(conf);
    }

    /// <summary>Creates a client for rootDir with an otherwise default config.</summary>
    public static Client NewFromRootDir(string rootDir) => New(new RunscConfig { RootDir = rootDir });

    /// <summary>The root directory.</summary>
    public string RootDir() => _conf.RootDir;

    /// <summary>The configuration.</summary>
    public RunscConfig Config() => _conf;

    /// <summary>Loads container id; id may be an unambiguous prefix.</summary>
    public RunscContainer Load(string id, LoadOpts opts, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return RunscContainer.Load(_conf.RootDir, new FullID { ContainerID = id }, opts);
    }

    /// <summary>The ids of every container under the root directory.</summary>
    public List<FullID> List(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return RunscContainer.List(_conf.RootDir);
    }

    /// <summary>The OCI state of container id.</summary>
    public SpecState State(string id, CancellationToken ct = default) => LoadReadOnly(id, ct).State();

    /// <summary>The OCI spec of container id.</summary>
    public Spec? Spec(string id, CancellationToken ct = default) => LoadReadOnly(id, ct).Spec;

    /// <summary>Pauses container id.</summary>
    public void Pause(string id, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        Wrap(id, () => Load(id, default, ct)).Pause();
    }

    /// <summary>Resumes container id.</summary>
    public void Resume(string id, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        Wrap(id, () => Load(id, default, ct)).Resume();
    }

    private RunscContainer LoadReadOnly(string id, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Wrap(id, () => Load(id, new LoadOpts { ReadOnly = true }, ct));
    }

    private static RunscContainer Wrap(string id, Func<RunscContainer> load)
    {
        try
        {
            return load();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"loading container {GoText.Quote(id)}: {e.Message}", e);
        }
    }
}
