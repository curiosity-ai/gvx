//go:build ignore

// Emitter for the golden data of pkg/tcpip/network/internal/multicast.
// oracle/golden_multicast.go copies it next to the package sources into a
// temporary main package (runPackageShadow), because the oracle cannot import
// an internal package. tests/Gvx.Tests/MulticastRouteTableTests.cs replays it.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

var mcKeys = []stack.UnicastSourceAndMulticastDestination{
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Destination: tcpip.AddrFrom4([4]byte{224, 0, 1, 1})},
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Destination: tcpip.AddrFrom4([4]byte{224, 0, 1, 1})},
	{Source: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Destination: tcpip.AddrFrom4([4]byte{239, 1, 2, 3})},
}

func hexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", b)
}

func routeString(r *InstalledRoute) string {
	var outs []string
	for _, o := range r.OutgoingInterfaces {
		outs = append(outs, fmt.Sprintf("%d:%d", o.ID, o.MinTTL))
	}
	return fmt.Sprintf("%d[%s]@%d", r.ExpectedInputInterface, strings.Join(outs, ","), r.LastUsedTimestamp().Sub(tcpip.MonotonicTime{}))
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	r := rand.New(rand.NewPCG(700, 17))
	for sc := 0; sc < 150; sc++ {
		clock := faketime.NewManualClock()
		var table RouteTable
		size := uint8(r.IntN(4))
		var cfg Config
		if r.IntN(10) != 0 {
			cfg = DefaultConfig(clock)
		}
		cfg.MaxPendingQueueSize = size
		err := table.Init(cfg)
		e2 := table.Init(cfg)
		fmt.Fprintf(w, "mnew %d %t => %v %v\n", size, cfg.Clock != nil, err, e2)
		if err != nil {
			continue
		}
		installed := map[int]*InstalledRoute{}
		for k := 0; k < 30; k++ {
			ki := r.IntN(len(mcKeys))
			key := mcKeys[ki]
			switch op := r.IntN(10); {
			case op < 4:
				payload := []byte{byte(k), byte(ki)}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
				res, ok := table.GetRouteOrInsertPending(key, pkt)
				pkt.DecRef()
				out := fmt.Sprintf("%t %s", ok, res.GetRouteResultState)
				if res.InstalledRoute != nil {
					out += " " + routeString(res.InstalledRoute)
				}
				fmt.Fprintf(w, "mget %d %d => %s\n", ki, k, out)
			case op < 6:
				in := tcpip.NICID(1 + r.IntN(3))
				var outs []stack.MulticastRouteOutgoingInterface
				for n := r.IntN(3); n > 0; n-- {
					outs = append(outs, stack.MulticastRouteOutgoingInterface{ID: tcpip.NICID(1 + r.IntN(3)), MinTTL: uint8(r.IntN(3))})
				}
				route := table.NewInstalledRoute(stack.MulticastRoute{ExpectedInputInterface: in, OutgoingInterfaces: outs})
				installed[ki] = route
				pkts := table.AddInstalledRoute(key, route)
				var ps []string
				for _, p := range pkts {
					ps = append(ps, hexOf(p.Data().AsRange().ToSlice()))
					p.DecRef()
				}
				var spec []string
				for _, o := range outs {
					spec = append(spec, fmt.Sprintf("%d.%d", o.ID, o.MinTTL))
				}
				if len(spec) == 0 {
					spec = []string{"-"}
				}
				fmt.Fprintf(w, "madd %d %d %s => %s ; %s\n", ki, in, strings.Join(spec, ","), routeString(route), strings.Join(ps, ","))
			case op < 7:
				fmt.Fprintf(w, "mremove %d => %t\n", ki, table.RemoveInstalledRoute(key))
			case op < 8:
				t, ok := table.GetLastUsedTimestamp(key)
				fmt.Fprintf(w, "mlast %d => %d %t\n", ki, t.Sub(tcpip.MonotonicTime{}), ok)
			case op < 9:
				d := []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 11 * time.Second}[r.IntN(4)]
				clock.Advance(d)
				if route, ok := installed[ki]; ok && r.IntN(2) == 0 {
					back := []time.Duration{0, time.Second, 20 * time.Second}[r.IntN(3)]
					route.SetLastUsedTimestamp(clock.NowMonotonic().Add(-back))
					fmt.Fprintf(w, "madvance %d %d %d => %s\n", d, ki, back, routeString(route))
				} else {
					fmt.Fprintf(w, "madvance %d %d -1 => ok\n", d, ki)
				}
			default:
				if r.IntN(3) == 0 {
					table.RemoveAllInstalledRoutes()
					fmt.Fprintf(w, "mremoveall => ok\n")
				} else {
					fmt.Fprintf(w, "mnop => ok\n")
				}
			}
		}
		table.Close()
	}
}
