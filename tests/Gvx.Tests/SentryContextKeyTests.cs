using Gvx.Sentry.Unimpl;
using UniqueIdPkg = Gvx.Sentry.UniqueId.UniqueId;
using UnimplPkg = Gvx.Sentry.Unimpl.Unimpl;

namespace Gvx.Tests;

/// <summary>Tests pkg/sentry/unimpl and pkg/sentry/uniqueid. Both only read context values, so there is no golden data.</summary>
public sealed class SentryContextKeyTests
{
    private sealed class Recorder : IEvents
    {
        public readonly List<ulong> Sysnos = [];

        public void EmitUnimplementedEvent(IContext ctx, ulong sysno) => Sysnos.Add(sysno);
    }

    private sealed class Provider : Sentry.UniqueId.IProvider
    {
        private ulong _next;

        public ulong UniqueID() => ++_next;
    }

    [Fact]
    public void UnimplementedEventsReachTheEmitter()
    {
        var rec = new Recorder();
        IContext ctx = Context.WithValue(Context.Background(), UnimplPkg.CtxEvents, rec);
        UnimplPkg.EmitUnimplementedEvent(ctx, 335);
        Assert.Equal([335ul], rec.Sysnos);

        // Without an emitter Go logs a warning and returns.
        UnimplPkg.EmitUnimplementedEvent(Context.Background(), 1);

        // A value of the wrong type panics in Go's type assertion.
        IContext bad = Context.WithValue(Context.Background(), UnimplPkg.CtxEvents, "x");
        Assert.Throws<InvalidCastException>(() => UnimplPkg.EmitUnimplementedEvent(bad, 1));
    }

    [Fact]
    public void KeysAreDistinctAcrossPackages()
    {
        // Go keys compare by type and value, so unimpl.CtxEvents (0) and
        // uniqueid.CtxGlobalUniqueID (0) never collide.
        IContext ctx = Context.WithValue(Context.Background(), UnimplPkg.CtxEvents, new Recorder());
        Assert.Throws<NullReferenceException>(() => UniqueIdPkg.GlobalFromContext(ctx));
    }

    [Fact]
    public void UniqueIdsComeFromContext()
    {
        var provider = new Provider();
        IContext ctx = Context.WithValues(Context.Background(), new Dictionary<object, object?>
        {
            [UniqueIdPkg.CtxGlobalUniqueID] = 42ul,
            [UniqueIdPkg.CtxGlobalUniqueIDProvider] = provider,
            [UniqueIdPkg.CtxInotifyCookie] = 7u,
        });
        Assert.Equal(42ul, UniqueIdPkg.GlobalFromContext(ctx));
        Assert.Same(provider, UniqueIdPkg.GlobalProviderFromContext(ctx));
        Assert.Equal(1ul, UniqueIdPkg.GlobalProviderFromContext(ctx).UniqueID());
        Assert.Equal(7u, UniqueIdPkg.InotifyCookie(ctx));

        // Go panics on a value of the wrong type.
        IContext bad = Context.WithValue(Context.Background(), UniqueIdPkg.CtxInotifyCookie, 7ul);
        Assert.Throws<InvalidCastException>(() => UniqueIdPkg.InotifyCookie(bad));
    }
}
