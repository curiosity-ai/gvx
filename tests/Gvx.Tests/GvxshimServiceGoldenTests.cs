// Replays tests/golden/gvxshim/service.txt, written by the service shadow
// build of oracle/golden_gvxshim.go (oracle/gvxshimsvcshadow/emit.go): the
// ttRPC task and sandbox handlers of internal/gvxshim/service.go.

using Grpc.Core;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;

namespace Gvx.Tests;

public sealed class GvxshimServiceGoldenTests
{
    private static ControlState Live() => new(DateTime.UtcNow.AddHours(1), TimeSpan.FromSeconds(1));

    private static string E(Exception? e) => e is null ? "ok" : "err " + e.Message.Replace("\n", "|", StringComparison.Ordinal);

    // Metadata as the Go emitter writes it: sorted keys, each with its values.
    private sealed record Md(params (string Key, string[] Values)[] Entries)
    {
        public string Text() => string.Join(',', Entries.OrderBy(e => e.Key, StringComparer.Ordinal)
            .Select(e => $"{e.Key}=[{string.Join(' ', e.Values.Select(v => GoText.Quote(v)))}]"));

        public List<KeyValuePair<string, string>> Pairs() =>
            [.. Entries.SelectMany(e => e.Values.Select(v => new KeyValuePair<string, string>(e.Key, v)))];
    }

    [Fact]
    public void HandlersMatchGo()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        string gen = string.Concat(Enumerable.Repeat("0f", 32));
        var id = new InstanceIdentity
        {
            Owner = "1000", ContainerdAddress = "unix:///run/containerd/containerd.sock", Namespace = "k8s.io", ID = "abc", Bundle = "/run/b",
        };
        var w = new List<string>();
        InstanceIdentity bad = id.Copy<InstanceIdentity>();
        bad.Namespace = "";
        (InstanceIdentity Id, string Gen, uint Pid, ControlState? State)[] news =
        [
            (id, gen, 7, Live()), (bad, gen, 7, Live()), (id, "xyz", 7, Live()), (id, gen, 0, Live()), (id, gen, 7, null),
        ];
        for (int i = 0; i < news.Length; i++)
        {
            Exception? err = null;
            try
            {
                Service.Create(news[i].Id, news[i].Gen, news[i].Pid, news[i].State, windows: false);
            }
            catch (RunscException e)
            {
                err = e;
            }
            w.Add($"new {i} {E(err)}");
        }

        Md Ns(params string[] v) => new((Service.NamespaceMetadata, v));
        Md Probe(params string[] v) => new((Service.NamespaceMetadata, ["k8s.io"]), (Service.StartupProbeMetadata, v));
        Md good = Ns("k8s.io");
        (string Method, Md? Md, string Id)[][] scripts =
        [
            [("connect", null, "abc"), ("connect", Ns(), "abc"), ("connect", Ns(""), "abc"), ("connect", Ns("a", "b"), "abc"), ("connect", Ns("other"), "abc")],
            [("connect", good, "-bad"), ("connect", good, ""), ("connect", good, "abd"), ("shutdown", good, "x y")],
            [("connect", Probe(gen), "abc"), ("connect", Probe("nope"), "abc"), ("connect", Probe(gen, gen), "abc")],
            [("shutdown", Probe(gen), "abc"), ("createsandbox", Probe(gen), "abc"), ("shutdownsandbox", Probe(gen), "abc")],
            [("connect", good, "abc"), ("connect", good, "abc"), ("connect", Probe(gen), "abc"), ("shutdown", good, "abc"), ("shutdown", good, "abc"),
                ("connect", Probe(gen), "abc"), ("connect", good, "abc")],
            [("createsandbox", good, "abc"), ("createsandbox", good, "abd"), ("shutdownsandbox", good, "abc"), ("shutdownsandbox", good, "abc"),
                ("createsandbox", good, "abc")],
            [("shutdown", good, "abc"), ("connect", good, "abc")],
            [("shutdownsandbox", good, "abc"), ("createsandbox", good, "abc")],
        ];
        for (int i = 0; i < scripts.Length; i++)
        {
            Service svc = Service.Create(id, gen, 4242, Live(), windows: false);
            foreach ((string method, Md? md, string cid) in scripts[i])
            {
                List<KeyValuePair<string, string>> pairs = md?.Pairs() ?? [];
                string res;
                try
                {
                    switch (method)
                    {
                        case "connect":
                            ConnectResponse r = svc.Connect(pairs, new ConnectRequest { Id = cid });
                            res = $"shim={r.ShimPid} task={r.TaskPid} version={GoText.Quote(r.Version)}";
                            break;
                        case "shutdown":
                            svc.Shutdown(pairs, new ShutdownRequest { Id = cid });
                            res = "empty";
                            break;
                        case "createsandbox":
                            svc.CreateSandbox(pairs, new CreateSandboxRequest { SandboxId = cid });
                            res = "nil=false";
                            break;
                        default:
                            svc.ShutdownSandbox(pairs, new ShutdownSandboxRequest { SandboxId = cid });
                            res = "response";
                            break;
                    }
                }
                catch (RpcException e)
                {
                    res = $"{(int)e.StatusCode} {GoText.Quote(e.Status.Detail)}";
                }
                w.Add($"call {i} {method} {(md is null ? "none" : md.Text())} {GoText.Quote(cid)} {res} stopping={(svc.State.Stopping ? "true" : "false")}");
            }
        }
        Assert.Equal(Golden.Lines("gvxshim", "service.txt"), w);
    }
}
