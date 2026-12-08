package main

// Golden data for the pkg/tcpip/link/sharedmem endpoints: a Go client
// endpoint and a Go server endpoint over a real queue pair of shared files.
// Each scenario writes random packets both ways and records what each side
// delivers. A sentinel packet ends every batch, and server writes retry
// until the client has posted buffers, so the records do not depend on
// timing. The ring bytes are covered by pipe.txt and queue.txt.
// tests/Gvx.Tests/SharedmemTests.cs replays the scenarios.
//
//	shm <bufsize> <caddr> <saddr> <virtio> <csum> => <client props> | <server props>
//	c2s <pkts> => <n> <err> | <server deliveries>
//	s2c <pkts> => <client deliveries>

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() {
	fdlSteps = append(fdlSteps, struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{"sharedmem.txt", fdlSharedmem})
}

// fdlShmRec records deliveries and counts sentinels.
type fdlShmRec struct {
	mu        sync.Mutex
	out       []string
	sentinels int
}

func (d *fdlShmRec) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	data := p.Data().AsRange().ToSlice()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.out = append(d.out, fmt.Sprintf("N%d/%s", proto, lnkPkt(p)))
	// The server pads completions to whole buffers (an upstream defect), so
	// look for the sentinel anywhere in the data.
	if bytes.Contains(data, fdlShmSentinel) {
		d.sentinels++
	}
}

func (d *fdlShmRec) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// take waits for the n-th sentinel and returns the deliveries so far.
func (d *fdlShmRec) take(n int) string {
	deadline := time.Now().Add(20 * time.Second)
	for {
		d.mu.Lock()
		if d.sentinels >= n {
			s := strings.Join(d.out, ",")
			d.out = nil
			d.mu.Unlock()
			if s == "" {
				return "-"
			}
			return s
		}
		d.mu.Unlock()
		if time.Now().After(deadline) {
			panic(fmt.Sprintf("sharedmem golden: sentinel never arrived: %d %q", d.sentinels, d.out))
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// fdlShmSentinel is the UDP header and payload of the sentinel: a client with
// a virtio header strips 10 bytes the server never added.
var fdlShmSentinel = fdlSentinel(false, false)[20:]

// fdlShmDir is where the queue files go: /dev/shm when it exists.
func fdlShmDir() string {
	if st, err := os.Stat(sharedmem.DefaultTmpDir); err == nil && st.IsDir() {
		return ""
	}
	return os.TempDir()
}

// fdlShmPkt builds a random outbound packet: link header (when eth) and payload.
func fdlShmPkt(r *rand.Rand, eth bool, sentinel bool) (string, *stack.PacketBuffer) {
	var payload []byte
	proto := header.IPv4ProtocolNumber
	switch k := r.IntN(6); {
	case sentinel:
		payload = fdlSentinel(false, false)
	case k < 2:
		payload = lnkIPv4(tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), 17, uint16(r.IntN(65536)), 0, 0, rbytes(r, r.IntN(300)))
	case k < 4:
		proto = header.IPv6ProtocolNumber
		payload = lnkIPv6(iptV6Addr(0xfd00, 2), iptV6Addr(0xfd00, 1), 17, nil, rbytes(r, r.IntN(2500)))
	case k < 5:
		// Never empty: the server cannot send a zero-length packet.
		payload = rbytes(r, 1+r.IntN(20))
		proto = tcpip.NetworkProtocolNumber(r.IntN(65536))
	default:
		payload = rbytes(r, 1+r.IntN(1500))
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 64, Payload: buffer.MakeWithData(payload)})
	p.NetworkProtocolNumber = proto
	p.EgressRoute.LocalLinkAddress = lnkMACs[0]
	p.EgressRoute.RemoteLinkAddress = lnkMACs[1]
	return fmt.Sprintf("%d.%s", proto, tcpHex(payload)), p
}

func fdlSharedmem(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 24; sc++ {
		bufSize := []uint32{2048, 256, 100, 1500}[r.IntN(4)]
		// Both sides must parse the sentinel, so they agree on the link
		// header, and only links with one add a virtio header (which the
		// server never strips).
		eth := r.IntN(2) == 0
		caddr, saddr := tcpip.LinkAddress(""), tcpip.LinkAddress("")
		if eth {
			caddr, saddr = lnkMACs[0], lnkMACs[1]
		}
		virtio := eth && r.IntN(3) == 0
		csum := r.IntN(2) == 0
		qp, err := sharedmem.NewQueuePair(sharedmem.QueueOptions{SharedMemPath: fdlShmDir()})
		if err != nil {
			panic(err)
		}
		client, err := sharedmem.New(sharedmem.Options{MTU: 1500, BufferSize: bufSize, LinkAddress: caddr, TX: qp.TXQueueConfig(), RX: qp.RXQueueConfig(),
			PeerFD: -1, TXChecksumOffload: csum, RXChecksumOffload: csum, VirtioNetHeaderRequired: virtio, GSOMaxSize: 32768})
		if err != nil {
			panic(err)
		}
		server, err := sharedmem.NewServerEndpoint(sharedmem.Options{MTU: 1400, BufferSize: bufSize, LinkAddress: saddr, TX: qp.TXQueueConfig(), RX: qp.RXQueueConfig(),
			PeerFD: -1, TXChecksumOffload: csum})
		if err != nil {
			panic(err)
		}
		crec, srec := &fdlShmRec{}, &fdlShmRec{}
		fmt.Fprintf(w, "shm %d %s %s %t %t => %s | %s\n", bufSize, tcpHex([]byte(caddr)), tcpHex([]byte(saddr)), virtio, csum, lnkProps(client), lnkProps(server))
		client.Attach(crec)
		server.Attach(srec)
		cs, ss := 0, 0
		for op := 0; op < 8; op++ {
			n := 1 + r.IntN(5)
			var specs []string
			var pkts []*stack.PacketBuffer
			c2s := r.IntN(2) == 0
			for i := 0; i <= n; i++ {
				spec, p := fdlShmPkt(r, true, i == n)
				if c2s {
					client.AddHeader(p)
				} else {
					server.AddHeader(p)
				}
				specs = append(specs, spec)
				pkts = append(pkts, p)
			}
			if c2s {
				res := lnkWrite(client, pkts)
				ss++
				fmt.Fprintf(w, "c2s %s => %s | %s\n", strings.Join(specs, ","), res, srec.take(ss))
				continue
			}
			// The client posts its receive buffers from its dispatch loop;
			// retry until the server can fill them.
			for len(pkts) > 0 {
				var l stack.PacketBufferList
				for _, p := range pkts {
					l.PushBack(p)
				}
				sent, err := server.WritePackets(l)
				for _, p := range pkts[:sent] {
					p.DecRef()
				}
				pkts = pkts[sent:]
				if err != nil {
					time.Sleep(time.Millisecond)
				}
			}
			cs++
			fmt.Fprintf(w, "s2c %s => %s\n", strings.Join(specs, ","), crec.take(cs))
		}
		// Stop the server: its loop ends after one more packet.
		server.Close()
		_, last := fdlShmPkt(r, false, true)
		client.AddHeader(last)
		lnkWrite(client, []*stack.PacketBuffer{last})
		server.Wait()
		client.Close()
		client.Wait()
		qp.Close()
	}
}
