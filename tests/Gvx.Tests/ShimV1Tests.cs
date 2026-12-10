// Unit tests of pkg/shim/v1/service.go (ShimRedirector) beside the
// end-to-end golden in ShimV1GoldenTests: the redirector adds no
// allocation to a forwarded call, swallows the Shutdown refusal, and maps
// errors to gRPC statuses.

using System.Threading.Channels;
using Google.Protobuf;
using Grpc.Core;
using Gvx.Containerd;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Shim.V1;
using Gvx.Shim.V1.Runsc;
using ProcExit = Gvx.Shim.V1.Proc.Exit;
using Runsccmd = Gvx.Shim.V1.Runsccmd.Runsccmd;

namespace Gvx.Tests;

[Collection(ShimProcessHooksCollection.Name)]
public sealed class ShimV1Tests
{
    private sealed class Discard : IPublisher
    {
        public void Publish(ShimContext ctx, string topic, IMessage evt)
        {
        }

        public void Close()
        {
        }
    }

    // Runs body with a redirector over a fresh runsc service; the service
    // reads its own exit channel, and the process monitor is restored.
    private static void WithRedirector(Action<ShimRedirector, ShimContext, ShutdownService> body)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        Channel<ProcExit> prevExit = Gvx.Shim.V1.Proc.Proc.ExitCh;
        Gvx.Shim.GoRunc.IProcessMonitor prev = Runsccmd.Monitor;
        Gvx.Shim.V1.Proc.Proc.ExitCh = Channel.CreateBounded<ProcExit>(32);
        var sd = new ShutdownService(ShimContext.Background, out ShimContext sctx);
        ShimContext ctx = ShimContext.WithNamespace(sctx, "default");
        try
        {
            ShimRedirector s = ShimRedirector.New(ctx, new Discard(), sd);
            Runsccmd.Monitor = prev;
            body(s, ctx, sd);
        }
        finally
        {
            sd.Shutdown();
            Runsccmd.Monitor = prev;
            Gvx.Shim.V1.Proc.Proc.ExitCh = prevExit;
        }
    }

    private static object? s_sink;

    [Fact]
    public void ConnectAllocatesOnlyTheReply()
    {
        WithRedirector((s, ctx, _) =>
        {
            var req = new ConnectRequest { Id = "c1" };
            // The sink keeps the reply on the heap: in Release builds the JIT
            // stack-allocates an object that does not escape, which would
            // measure the direct construction as zero bytes.
            long direct = Alloc.Min(() => s_sink = new ConnectResponse { ShimPid = 1, TaskPid = 0 });
            long viaRedirector = Alloc.Min(() => s_sink = s.Connect(ctx, req));
            Assert.Equal(direct, viaRedirector);
        });
    }

    [Fact]
    public void ShutdownWithContainersReturnsEmpty()
    {
        WithRedirector((s, ctx, sd) =>
        {
            // No container: the runsc service agrees and the shutdown starts.
            Assert.NotNull(s.Shutdown(ctx, new ShutdownRequest { Id = "c1" }));
            Assert.True(sd.Done.WaitHandle.WaitOne(TimeSpan.FromSeconds(10)));
        });
    }

    [Fact]
    public void ErrorsBecomeStatuses()
    {
        WithRedirector((s, ctx, _) =>
        {
            RpcException e = Assert.Throws<RpcException>(() => s.State(ctx, new StateRequest { Id = "nope" }));
            Assert.Equal(StatusCode.NotFound, e.StatusCode);
            Assert.Equal("container not created: not found", e.Status.Detail);
            e = Assert.Throws<RpcException>(() => s.PingSandbox(ctx, new PingRequest { SandboxId = "c1" }));
            Assert.Equal(StatusCode.Unimplemented, e.StatusCode);
            Assert.Equal("not implemented", e.Status.Detail);
            e = Assert.Throws<RpcException>(() => s.Checkpoint(ctx, new CheckpointTaskRequest { Id = "c1" }));
            Assert.Equal(StatusCode.Unimplemented, e.StatusCode);
        });
    }

    [Fact]
    public void ResolveGroupingPrefersContainerd()
    {
        Assert.Equal("c1", ShimManager.ResolveGrouping("c1", null));
        Assert.Equal("pod", ShimManager.ResolveGrouping("c1", new Dictionary<string, string> { ["io.kubernetes.cri.sandbox-id"] = "pod", ["io.kubernetes.cri-o.SandboxID"] = "crio" }));
        Assert.Equal("crio", ShimManager.ResolveGrouping("c1", new Dictionary<string, string> { ["io.kubernetes.cri-o.SandboxID"] = "crio" }));
    }
}
