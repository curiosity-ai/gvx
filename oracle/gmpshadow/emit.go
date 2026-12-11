//go:build ignore

// Emitter for the golden data of the generic multicast protocol of
// pkg/tcpip/network/internal/ip. oracle/golden_gmp.go copies it next to the
// package sources into a temporary main package (runPackageShadow).
// tests/Gvx.Tests/GenericMulticastProtocolTests.cs replays it.
//
// Go walks the groups in map order and draws one random delay per group, so
// the random source returns a constant: every draw then gives the same delay
// whatever the order. Sends are logged and sorted after each op, and each v2
// report sorts its records.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand"
	mrand "math/rand/v2"
	"os"
	"sort"
	"strings"
	"time"
	"z.gfire.dev/gvx/pkg/sync"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

type constSource struct{ v int64 }

func (c *constSource) Int63() int64 { return c.v }
func (*constSource) Seed(int64)     {}

var gmpGroups = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{224, 0, 0, 1}), tcpip.AddrFrom4([4]byte{224, 0, 1, 1}), tcpip.AddrFrom4([4]byte{224, 0, 1, 2}),
	tcpip.AddrFrom4([4]byte{239, 1, 2, 3}), tcpip.AddrFrom4([4]byte{}),
}

type fakeProto struct {
	enabled bool
	fail    bool
	log     *[]string
}

type fakeBuilder struct {
	p       *fakeProto
	records []string
}

func (b *fakeBuilder) AddRecord(t MulticastGroupProtocolV2ReportRecordType, g tcpip.Address) {
	b.records = append(b.records, fmt.Sprintf("%d.%s", t, g))
}

func (b *fakeBuilder) Send() (bool, tcpip.Error) {
	if len(b.records) == 0 {
		return false, nil
	}
	sort.Strings(b.records)
	if b.p.fail {
		*b.p.log = append(*b.p.log, "v2fail:"+strings.Join(b.records, "+"))
		return false, &tcpip.ErrNoBufferSpace{}
	}
	*b.p.log = append(*b.p.log, "v2:"+strings.Join(b.records, "+"))
	return true, nil
}

func (p *fakeProto) Enabled() bool { return p.enabled }
func (p *fakeProto) SendReport(g tcpip.Address) (bool, tcpip.Error) {
	if p.fail {
		*p.log = append(*p.log, "repfail:"+g.String())
		return false, &tcpip.ErrNoBufferSpace{}
	}
	*p.log = append(*p.log, "rep:"+g.String())
	return true, nil
}
func (p *fakeProto) SendLeave(g tcpip.Address) tcpip.Error {
	*p.log = append(*p.log, "leave:"+g.String())
	return nil
}
func (*fakeProto) ShouldPerformProtocol(g tcpip.Address) bool {
	return g != tcpip.AddrFrom4([4]byte{224, 0, 0, 1})
}
func (p *fakeProto) NewReportV2Builder() MulticastGroupProtocolV2ReportBuilder {
	return &fakeBuilder{p: p}
}
func (*fakeProto) V2QueryMaxRespCodeToV2Delay(code uint16) time.Duration {
	return time.Duration(code) * 100 * time.Millisecond
}
func (*fakeProto) V2QueryMaxRespCodeToV1Delay(code uint16) time.Duration {
	return time.Duration(code) * 100 * time.Millisecond
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	r := mrand.New(mrand.NewPCG(800, 17))
	for sc := 0; sc < 200; sc++ {
		gmpScenario(w, r, 30)
	}
	// Scenarios with restores, from their own random source so the lines
	// above stay as they were.
	r = mrand.New(mrand.NewPCG(801, 17))
	for sc := 0; sc < 60; sc++ {
		gmpScenario(w, r, 33)
	}
}

// gmpScenario runs one random scenario of 40 operations drawn from the first
// nops operation kinds; kinds 30 and up restore the state.
func gmpScenario(w *bufio.Writer, r *mrand.Rand, nops int) {
	{
		var log []string
		var mu sync.RWMutex
		clock := faketime.NewManualClock()
		p := &fakeProto{enabled: r.IntN(6) != 0, log: &log}
		cv := r.Int64N(1 << 40)
		maxDelay := []time.Duration{0, time.Second, 10 * time.Second}[r.IntN(3)]
		var g GenericMulticastProtocolState
		g.Init(&mu, GenericMulticastProtocolOptions{
			Rand:                      rand.New(&constSource{v: cv}),
			Clock:                     clock,
			Protocol:                  p,
			MaxUnsolicitedReportDelay: maxDelay,
		})
		fmt.Fprintf(w, "gnew %d %d %t => ok\n", cv, maxDelay, p.enabled)
		for k := 0; k < 40; k++ {
			gi := r.IntN(len(gmpGroups) - 1)
			ga := gmpGroups[gi]
			var line string
			mu.Lock()
			switch op := r.IntN(nops); {
			case op < 6:
				g.JoinGroupLocked(ga)
				line = fmt.Sprintf("gjoin %d => %t", gi, g.IsLocallyJoinedRLocked(ga))
			case op < 10:
				line = fmt.Sprintf("gleave %d => %t %t", gi, g.LeaveGroupLocked(ga), g.IsLocallyJoinedRLocked(ga))
			case op < 12:
				if r.IntN(2) == 0 {
					gi = len(gmpGroups) - 1
				}
				d := time.Duration(r.IntN(3)) * time.Second
				g.HandleQueryLocked(gmpGroups[gi], d)
				line = fmt.Sprintf("gq1 %d %d => %t", gi, d, g.GetV1ModeLocked())
			case op < 16:
				if r.IntN(2) == 0 {
					gi = len(gmpGroups) - 1
				}
				code := uint16(r.IntN(30))
				ns := r.IntN(3)
				b := make([]byte, header.IGMPv3QueryMinimumSize+4*ns)
				binary.BigEndian.PutUint16(b[10:], uint16(ns))
				for i := 0; i < ns; i++ {
					copy(b[12+4*i:], []byte{10, 0, 0, byte(1 + r.IntN(3))})
				}
				it, _ := header.IGMPv3Query(b).Sources()
				rv := uint8(r.IntN(4))
				qi := []time.Duration{0, 0, 10 * time.Second}[r.IntN(3)]
				g.HandleQueryV2Locked(gmpGroups[gi], code, it, rv, qi)
				line = fmt.Sprintf("gq2 %d %d %x %d %d => ok", gi, code, b, rv, qi)
			case op < 17:
				g.HandleReportLocked(ga)
				line = fmt.Sprintf("greport %d => ok", gi)
			case op < 18:
				g.MakeAllNonMemberLocked()
				line = "gnonmember => ok"
			case op < 19:
				g.InitializeGroupsLocked()
				line = "ginit => ok"
			case op < 20:
				g.SendQueuedReportsLocked()
				line = "gqueued => ok"
			case op < 21:
				// Callers leave every group before disabling the protocol and
				// announce them again after enabling it.
				en := r.IntN(3) != 0
				if en {
					p.enabled = true
					g.InitializeGroupsLocked()
				} else {
					g.MakeAllNonMemberLocked()
					p.enabled = false
				}
				line = fmt.Sprintf("genabled %t => ok", en)
			case op < 22:
				p.fail = r.IntN(3) == 0
				line = fmt.Sprintf("gfail %t => ok", p.fail)
			case op < 23:
				v := r.IntN(2) == 0
				line = fmt.Sprintf("gv1 %t => %t", v, g.SetV1ModeLocked(v))
			case op >= 30:
				// A checkpoint keeps no timers: stop them, as a restored
				// state has none, then restore.
				for _, info := range g.memberships {
					info.delayedReportJob.Cancel()
				}
				for _, t := range []tcpip.Timer{g.modeTimer, g.generalQueryV2Timer, g.stateChangedReportV2Timer} {
					if t != nil {
						t.Stop()
					}
				}
				g.Restore(&mu, rand.New(&constSource{v: cv}))
				line = "grestore => ok"
			default:
				d := []time.Duration{0, 100 * time.Millisecond, time.Second, 5 * time.Second, 300 * time.Second}[r.IntN(5)]
				mu.Unlock()
				clock.Advance(d)
				mu.Lock()
				line = fmt.Sprintf("gadvance %d => %t", d, g.GetV1ModeLocked())
			}
			mu.Unlock()
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			mu.Lock()
			sort.Strings(log)
			if len(log) > 0 {
				fmt.Fprintf(w, "glog => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
			var joined []string
			for i, a := range gmpGroups[:len(gmpGroups)-1] {
				if g.IsLocallyJoinedRLocked(a) {
					joined = append(joined, fmt.Sprint(i))
				}
			}
			mu.Unlock()
			fmt.Fprintf(w, "gstate => %s\n", strings.Join(joined, ","))
		}
	}
}
