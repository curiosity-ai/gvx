//go:build ignore

// This file is not part of the oracle build. oracle/golden_hvf.go runs it
// with the host-independent files of .references/pkg/sentry/platform/hvf
// (see runOSShadow) on Linux. Every line carries its inputs, so the C#
// replay (tests/Gvx.Tests/HvfGoldenTests.cs) needs no random source.

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
)

// vmState keeps the counter fields of vm_darwin.go, which the shadow does not copy.
type vmState struct {
	counterState    atomic.Pointer[counterDomainState]
	counterUpdateMu sync.Mutex
	counterCheckGen atomic.Uint64
	machAbsFn       func() uint64
	hostCounterFn   func() uint64
	calibWaitFn     func()
}

// pageSize4K comes from hvf.go, which the shadow does not copy.
const pageSize4K = 4096

// hvfESRAccessType and hvfUntaggedUserAddr are copies of ESRAccessType and
// UntaggedUserAddr of pkg/hostarch/hostarch_arm64.go, which the amd64 oracle
// host does not build.
const (
	hvfESRELxECShift   = 26
	hvfESRELxECMask    = 0x3F << hvfESRELxECShift
	hvfESRELxECIABTLow = 0x20
	hvfESRELxECDABTLow = 0x24
	hvfESRELxWNR       = 1 << 6
	hvfESRELxCM        = 1 << 8
)

func hvfESRAccessType(code uint64) hostarch.AccessType {
	switch (code & hvfESRELxECMask) >> hvfESRELxECShift {
	case hvfESRELxECIABTLow:
		return hostarch.Execute
	case hvfESRELxECDABTLow:
		if code&(hvfESRELxWNR|hvfESRELxCM) == hvfESRELxWNR {
			return hostarch.Write
		}
		return hostarch.Read
	default:
		return hostarch.NoAccess
	}
}

func hvfUntaggedUserAddr(addr hostarch.Addr) hostarch.Addr {
	return hostarch.Addr(int64(addr<<8) >> 8)
}

// vcpuWorker stands in for the worker type of worker_darwin.go.
type vcpuWorker struct{}

// The counter reads of counter_darwin_arm64.s and hv_darwin_arm64.go.
func readMachAbsoluteTime() uint64   { panic("hvf emitter: no mach_absolute_time") }
func readHostVirtualCounter() uint64 { panic("hvf emitter: no host counter") }
func readCounterFreq() uint64        { return 24_000_000 }

var emOut *bufio.Writer

func p(format string, a ...any) { fmt.Fprintf(emOut, format+"\n", a...) }

func emErr(err error) string {
	if err == nil {
		return "nil"
	}
	return fmt.Sprintf("%q", err.Error())
}

func emAccess(at hostarch.AccessType) string {
	s := []byte("---")
	if at.Read {
		s[0] = 'r'
	}
	if at.Write {
		s[1] = 'w'
	}
	if at.Execute {
		s[2] = 'x'
	}
	return string(s)
}

func emAction(a exitAction) string {
	s := fmt.Sprintf("%d", a.kind)
	if a.info != nil {
		s += fmt.Sprintf(" %d/%d/%#x %s", a.info.Signo, a.info.Code, a.info.Addr(), emAccess(a.at))
	}
	return s + " " + emErr(a.err)
}

// emProbe replays a script of counter probe results.
type emProbe struct {
	offs    []uint64
	offErrs []bool
	setErr  bool
	samples [][4]uint64 // machMid, guest, bracket, ok
	log     []string
}

func (e *emProbe) getVTimerOffset() (uint64, error) {
	o, bad := e.offs[0], e.offErrs[0]
	e.offs, e.offErrs = e.offs[1:], e.offErrs[1:]
	e.log = append(e.log, "get")
	if bad {
		return 0, errors.New("fake: vtimer offset")
	}
	return o, nil
}

func (e *emProbe) setVTimerOffset(off uint64) error {
	e.log = append(e.log, fmt.Sprintf("set=%#x", off))
	if e.setErr {
		return errors.New("fake: set vtimer offset")
	}
	return nil
}

func (e *emProbe) sampleGuestCNTVCT() (uint64, uint64, uint64, bool) {
	s := e.samples[0]
	e.samples = e.samples[1:]
	e.log = append(e.log, "sample")
	return s[0], s[1], s[2], s[3] != 0
}

func emState(v *vmState) string {
	st := v.counterState.Load()
	if st == nil {
		return "nil"
	}
	return fmt.Sprintf("voff=%#x off=%#x sleep=%#x drift=%d gen=%d ok=%t reason=%q check=%d", st.vtimerOffset, uint64(st.offset),
		uint64(st.sleepDelta), st.driftCycles, st.gen, st.ok, st.reason, v.counterCheckGen.Load())
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	emOut = bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(2026, 13))

	page := buildVectorPage()
	sum := sha256.Sum256(page)
	p("vector %s", hex.EncodeToString(sum[:]))
	p("comm %d %d %d %d %d %d", unsafe.Sizeof(CommPage{}), commOffFlags, commOffRoot, commOffVRegs, commOffFPSR, commOffFPCR)
	p("consts %#x %#x %#x %#x %d %#x %#x %#x %#x %#x", sctlrEL1, sctlrRes1, kernelBaseVA, kernelCommBaseVA, kernelCommPages,
		counterProbeAddr, maxUserAddress, hostPageSize, cntvCtlMasked, pstateUserMask)

	ecs := []uint64{0x15, 0x01, 0x18, 0x20, 0x24, 0x22, 0x26, 0x2C, 0x3C, 0x32, 0x30, 0x34, 0x00, 0x16}
	for i := 0; i < 120; i++ {
		vec := []uint64{8, 8, 8, 8, 4, 9, 11}[r.IntN(7)]
		ec := ecs[r.IntN(len(ecs))]
		esr := ec<<26 | r.Uint64()&0x1ffffff
		far, pc, sp := r.Uint64()&0xffffffffffff, r.Uint64()&0xffffffffffff, r.Uint64()&0xffffffffffff
		p("stub %d %#x %#x %#x %#x %s", vec, esr, far, pc, sp, emAction(decodeStubExit(vec, esr, far, pc, sp)))
	}
	for i := 0; i < 120; i++ {
		ec := ecs[r.IntN(len(ecs))]
		syn := ec<<26 | r.Uint64()&0x1ffffff
		va, ipa := r.Uint64(), r.Uint64()&0xfffffffff
		p("hv %#x %#x %#x %s", syn, va, ipa, emAction(decodeHypervisorExit(syn, va, ipa)))
	}
	for _, c := range []uint32{hvSuccess, hvErrGeneral, hvErrBusy, hvErrBadArg, hvErrNoRes, hvErrNoDevice, hvErrDenied, hvErrFault, hvErrUnsupport, 0xfae94004, 7} {
		err := hvResult("hv_vm_create", uintptr(c)|0xdead_0000_0000)
		code, ok := hvCode(fmt.Errorf("wrapped: %w", err))
		p("hverr %#x %q %s %#x %t", c, hvCodeName(c), emErr(err), code, ok)
	}

	for _, freq := range []uint64{0, 1, 24_000_000, 1_000_000_000, 1 << 63} {
		for _, d := range []time.Duration{-1, 0, 1, 4 * time.Microsecond, 40 * time.Microsecond, time.Millisecond, time.Hour} {
			p("ticks %d %d %d", d, freq, spinTicks(d, freq))
		}
		for _, procs := range []int{1, 2} {
			h := newHandoffPolicy(freq, procs)
			p("policy %d %d %d %d %d %d %d %d", freq, procs, h.workerSpin, h.workerCold, h.callerSpin, h.callerCold, h.burstWindow, h.yieldInterval)
		}
	}

	// Counter calibration scenarios.
	type step struct {
		name  string
		probe emProbe
		mach  []uint64
		host  []uint64
	}
	ok := func(m, g, b uint64) [4]uint64 { return [4]uint64{m, g, b, 1} }
	base := []step{
		{name: "ok", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), ok(98000, 97000, 12)}}},
		{name: "offerr", probe: emProbe{offs: []uint64{0}, offErrs: []bool{true}}},
		{name: "s1", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{{0, 0, 0, 0}}}},
		{name: "s2", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), {0, 0, 0, 0}}}},
		{name: "mono", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), ok(40000, 39000, 10)}}},
		{name: "range", probe: emProbe{offs: []uint64{60000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), ok(98000, 97000, 10)}}},
		{name: "delta", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), ok(50500, 49500, 10)}}},
		{name: "noise", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 3000), ok(98000, 97000, 10)}}},
		{name: "skew", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 49000, 10), ok(98000, 98000, 10)}}},
		{name: "formula", probe: emProbe{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(50000, 40000, 10), ok(98000, 88000, 10)}}},
		{name: "hostma", probe: emProbe{offs: []uint64{100000}, offErrs: []bool{false}, samples: [][4]uint64{ok(150000, 50000, 10), ok(198000, 98000, 10)}}},
	}
	for _, s := range base {
		v := &vmState{calibWaitFn: func() {}}
		mach := uint64(120000)
		if s.name == "hostma" {
			mach = 90000
		}
		host := uint64(7_000_000)
		v.machAbsFn = func() uint64 { mach += 3; return mach }
		v.hostCounterFn = func() uint64 { host += 2; return host }
		pr := s.probe
		v.calibrateWithProbe(&pr)
		p("calib %s %s | %s", s.name, strings.Join(pr.log, ","), emState(v))
		if !v.supportsHostVDSO() {
			continue
		}
		// Workers that agree, need an alignment, or diverge.
		for _, w := range []emProbe{
			{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(200000, 199000, 8)}},
			{offs: []uint64{5, 1000}, offErrs: []bool{false, false}, samples: [][4]uint64{ok(200000, 199000, 8)}},
			{offs: []uint64{5}, offErrs: []bool{false}, setErr: true},
			{offs: []uint64{5, 6}, offErrs: []bool{false, false}},
			{offs: []uint64{1000}, offErrs: []bool{false}, samples: [][4]uint64{ok(200000, 150000, 8)}},
		} {
			v2 := &vmState{}
			v2.counterState.Store(v.counterState.Load())
			v2.verifyProbe(&w)
			p("verify %s | %s", strings.Join(w.log, ","), emState(v2))
		}
		g, gok := v.guestCycles()
		p("cycles %d %t %d | %s", g, gok, v.guestCounterValue(), emState(v))
		// A host sleep moves the host counter against mach_absolute_time.
		host += 500000
		v.checkCounterDrift()
		p("drift | %s", emState(v))
		v.checkCounterDrift()
		p("drift | %s", emState(v))
		mach = 500
		g, gok = v.guestCycles()
		p("cycles %d %t %d | %s", g, gok, v.guestCounterValue(), emState(v))
		v.disableCounterVDSO("again")
		p("disable | %s %q", emState(v), v.counterCalibReason())
	}
	var nv *vmState
	off, gen, okk := nv.guestCounterState()
	p("nil %d %d %t %t", off, gen, okk, nv.supportsHostVDSO())
	p("abs %d %d %d %d", absDiffInt64(-5, 7), absDiffInt64(7, -5), absDiffUint64(3, 10), absDiffUint64(10, 3))
	p("safe %t %t", guestCounterInSafeSignedRange(1<<62), guestCounterInSafeSignedRange(1<<63-1<<50))

	if err := emOut.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
