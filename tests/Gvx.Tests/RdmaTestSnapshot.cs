// The twin of oracle/syscallsgolden/rdma_init_test.go: the device snapshot
// behind NETLINK_RDMA sockets in the rdma script of tests/golden/syscalls.
// Keep the two identical. The second device has malformed attributes.

using Gvx.Rdma;
using RdmaNetlink = Gvx.Sentry.Socket.Netlink.Rdma.Rdma;

namespace Gvx.Tests;

internal static class RdmaTestSnapshot
{
    private static readonly Lazy<bool> s_done = new(() =>
    {
        RdmaNetlink.Register();
        RdmaNetlink.Init(new Snapshot
        {
            VerbsABIVersion = "6",
            Devices =
            [
                new Device
                {
                    Uverbs = "uverbs0",
                    IBDev = "mlx5_0",
                    Dev = "231:192",
                    ABIVersion = "1",
                    DriverID = 4,
                    IBAttrs = new() { ["node_type"] = "1: CA", ["node_guid"] = "0002:c903:0031:7a2e" },
                    Ports = new() { ["1"] = new Port() },
                },
                new Device
                {
                    Uverbs = "uverbs1",
                    IBDev = "rxe0",
                    Dev = "bad",
                    ABIVersion = "x",
                    DriverID = 12,
                    IBAttrs = new() { ["node_type"] = "weird", ["node_guid"] = "zz" },
                    Ports = new() { ["1"] = new Port(), ["2"] = new Port() },
                },
            ],
        });
        return true;
    });

    /// <summary>Registers NETLINK_RDMA and publishes the snapshot once, as the Go binary's init does.</summary>
    public static void Register() => _ = s_done.Value;
}
