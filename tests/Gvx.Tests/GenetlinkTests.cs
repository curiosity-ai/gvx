// Unit tests of pkg/sentry/socket/netlink/genetlink that mirror
// genetlink_test.go. The script "genetlink" of tests/golden/syscalls pins the
// protocol against the Go oracle.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Genetlink;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using GenetlinkPkg = Gvx.Sentry.Socket.Netlink.Genetlink.Genetlink;

namespace Gvx.Tests;

public sealed class GenetlinkTests
{
    [Fact]
    public void RegisterFamilyRejectsInvalidFamilies()
    {
        GenetlinkTestFamily.Register();
        Assert.Throws<InvalidOperationException>(() => GenetlinkPkg.RegisterFamily(new Family { Name = "" }));
        Assert.Throws<InvalidOperationException>(() => GenetlinkPkg.RegisterFamily(new Family { Name = "abcdefghijklmnop" }));
        Assert.Throws<InvalidOperationException>(() => GenetlinkPkg.RegisterFamily(new Family { Name = "nohandler", Ops = [new Op { Cmd = 1 }] }));
        Assert.Throws<InvalidOperationException>(() => GenetlinkPkg.RegisterFamily(new Family { Name = "nlctrl" }));
        Assert.Throws<InvalidOperationException>(() => GenetlinkPkg.RegisterFamily(new Family { Name = "gvx_test" }));
    }

    [Fact]
    public void TestFamilyFollowsTheController()
    {
        Family f = GenetlinkTestFamily.Register();
        Assert.Equal(GenetlinkPkg.ControllerID + 1, f.ID());
    }

    [Fact]
    public void ParseAttrsClearsTheNestedFlagAndKeepsTheLast()
    {
        var b = new NestedAttr();
        b.PutAttr((ushort)(1 | Linux.NLA_F_NESTED), 7u);
        b.PutAttr(2, (ushort)3);
        b.PutAttr(1, 9u);
        Dictionary<ushort, BytesView>? attrs = GenetlinkPkg.ParseAttrs(new AttrsView(b.Span.ToArray()));
        Assert.NotNull(attrs);
        Assert.Equal(2, attrs.Count);
        Assert.True(attrs[1].TryUint32(out uint v));
        Assert.Equal(9u, v);
        Assert.Null(GenetlinkPkg.ParseAttrs(new AttrsView(new byte[] { 8, 0, 1 })));
    }
}
