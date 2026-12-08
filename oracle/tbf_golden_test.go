package main

// TestGoldenTbf writes tbf.txt when GVX_GOLDEN_TBF names a directory (see
// goldenTbf). Every input the driver draws is printed.
//
//	new <rate> <burst> <lower> => ok | err <message>
//	run <rate> <burst> <queueLen> <mtu>
//	write <size> => <result> | <batches>
//	burst <size,size,...> => <result,...> | <batches>   (a barrier after each write)
//	advance <ns> => ok | <batches>
//	close => ok | <batches>
//	end
//
// Batches are the WritePackets calls the discipline made on its lower
// endpoint since the previous line, as @<ns since start>:<size,size,...>
// joined by spaces, or "-". Lowers are chan (channel, no GSO), host (channel
// with host GSO), eth (ethernet over a host GSO channel), and gvisor
// (channel with gVisor GSO).

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/qdisc/tbf"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// tbfLower records the batches written to it.
type tbfLower struct {
	*channel.Endpoint
	mu    sync.Mutex
	start time.Time
	out   []string
}

func (l *tbfLower) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	sizes := make([]string, 0, pkts.Len())
	for _, p := range pkts.AsSlice() {
		sizes = append(sizes, fmt.Sprint(p.Size()))
	}
	l.mu.Lock()
	l.out = append(l.out, fmt.Sprintf("@%d:%s", time.Since(l.start).Nanoseconds(), strings.Join(sizes, ",")))
	l.mu.Unlock()
	return pkts.Len(), nil
}

func (l *tbfLower) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.out) == 0 {
		return "-"
	}
	s := strings.Join(l.out, " ")
	l.out = nil
	return s
}

func tbfErrName(e tcpip.Error) string {
	if e == nil {
		return "ok"
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", e), "*tcpip.")
}

func TestGoldenTbf(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_TBF")
	if dir == "" {
		t.Skip("GVX_GOLDEN_TBF not set")
	}
	f, err := os.Create(filepath.Join(dir, "tbf.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	synctest.Test(t, func(t *testing.T) { tbfNewCases(w) })
	r := rand.New(rand.NewPCG(0x746266, 3))
	for run := 0; run < 40; run++ {
		seed := r.Uint64()
		synctest.Test(t, func(t *testing.T) { tbfRun(w, rand.New(rand.NewPCG(seed, 9))) })
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func tbfMakeLower(kind string, mtu uint32) stack.LinkEndpoint {
	c := channel.New(4, mtu, "")
	switch kind {
	case "host", "eth":
		c.SupportedGSOKind = stack.HostGSOSupported
	case "gvisor":
		c.SupportedGSOKind = stack.GVisorGSOSupported
	}
	if kind == "eth" {
		return ethernet.New(c)
	}
	return &tbfLower{Endpoint: c}
}

func tbfNewCases(w *bufio.Writer) {
	rates := []uint64{0, 1, 1000, 125000, 1e9, 2e9, 1 << 63, ^uint64(0)}
	bursts := []uint32{0, 1, 1499, 1500, 1514, 32767, 32768, 32782, 65536, ^uint32(0)}
	for _, kind := range []string{"chan", "host", "eth", "gvisor"} {
		for _, rate := range rates {
			for _, burst := range bursts {
				q, err := tbf.New(tbfMakeLower(kind, 1500), tcpip.NewStdClock(), rate, burst, 4)
				if err != nil {
					fmt.Fprintf(w, "new %d %d %s => err %s\n", rate, burst, kind, err)
					continue
				}
				q.Close()
				fmt.Fprintf(w, "new %d %d %s => ok\n", rate, burst, kind)
			}
		}
	}
}

func tbfRun(w *bufio.Writer, r *rand.Rand) {
	rate := []uint64{1500, 10000, 125000, 1000000, 12500000}[r.IntN(5)]
	mtu := uint32(576 + r.IntN(1000))
	burst := mtu + uint32(r.IntN(5000))
	queueLen := uint32(1 + r.IntN(8))
	if r.IntN(3) == 0 {
		queueLen = uint32(40 + r.IntN(30))
	}
	lower := &tbfLower{Endpoint: channel.New(4, mtu, ""), start: time.Now()}
	q, err := tbf.New(lower, tcpip.NewStdClock(), rate, burst, queueLen)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "run %d %d %d %d\n", rate, burst, queueLen, mtu)
	pktTime := int64(uint64(mtu) * 1e9 / rate)
	write := func(size int) string {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, size))})
		defer pkt.DecRef()
		return tbfErrName(q.WritePacket(pkt))
	}
	size := func() int {
		if r.IntN(12) == 0 {
			return int(burst) - 5 + r.IntN(10)
		}
		return 1 + r.IntN(int(mtu))
	}
	for op := 0; op < 80; op++ {
		var line string
		switch k := r.IntN(10); {
		case k < 4:
			s := size()
			line = fmt.Sprintf("write %d => %s", s, write(s))
		case k < 5:
			n := 2 + r.IntN(60)
			sizes := make([]string, n)
			res := make([]string, n)
			for i := range sizes {
				s := size()
				sizes[i] = fmt.Sprint(s)
				res[i] = write(s)
				// Let the dispatcher run, so queue space does not depend
				// on scheduling.
				synctest.Wait()
			}
			line = fmt.Sprintf("burst %s => %s", strings.Join(sizes, ","), strings.Join(res, ","))
		case k < 9:
			var d int64
			switch r.IntN(4) {
			case 0:
				d = 0
			case 1:
				d = r.Int64N(pktTime + 1)
			case 2:
				d = r.Int64N(10*pktTime + 1)
			default:
				d = r.Int64N(1000) + 1
			}
			time.Sleep(time.Duration(d))
			line = fmt.Sprintf("advance %d => ok", d)
		default:
			if r.IntN(8) != 0 {
				line = "advance 0 => ok"
				break
			}
			q.Close()
			line = "close => ok"
		}
		synctest.Wait()
		fmt.Fprintf(w, "%s | %s\n", line, lower.take())
	}
	q.Close()
	synctest.Wait()
	fmt.Fprintf(w, "close => ok | %s\nend\n", lower.take())
}
