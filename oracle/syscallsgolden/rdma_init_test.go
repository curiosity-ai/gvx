package syscallsgolden

import (
	"z.gfire.dev/gvx/pkg/rdma"
	rdmanetlink "z.gfire.dev/gvx/pkg/sentry/socket/netlink/rdma"
)

// rdmaTestSnapshot is the device snapshot behind NETLINK_RDMA sockets in the
// rdma script (scripts_test.go). Its C# twin is
// tests/Gvx.Tests/RdmaTestSnapshot.cs; keep the two identical. The second device has malformed attributes.
var rdmaTestSnapshot = &rdma.Snapshot{
	VerbsABIVersion: "6",
	Devices: []rdma.Device{
		{
			Uverbs:     "uverbs0",
			IBDev:      "mlx5_0",
			Dev:        "231:192",
			ABIVersion: "1",
			DriverID:   4,
			IBAttrs:    map[string]string{"node_type": "1: CA", "node_guid": "0002:c903:0031:7a2e"},
			Ports:      map[string]rdma.Port{"1": {}},
		},
		{
			Uverbs:     "uverbs1",
			IBDev:      "rxe0",
			Dev:        "bad",
			ABIVersion: "x",
			DriverID:   12,
			IBAttrs:    map[string]string{"node_type": "weird", "node_guid": "zz"},
			Ports:      map[string]rdma.Port{"1": {}, "2": {}},
		},
	},
}

func init() { rdmanetlink.Init(rdmaTestSnapshot) }
