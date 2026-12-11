package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	gvxerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/hostarch"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/arch/fpu"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("arch", goldenArch) }

// goldenArch writes the golden data of pkg/sentry/limits and the amd64 half
// of pkg/sentry/arch and pkg/sentry/arch/fpu. golden_archarm.go adds the
// arm64 half through a shadow build.
//
// The vectors avoid host-dependent results. The FP state of each context is
// a buffer the step fills itself, so its size does not follow the host XSAVE
// area. A state that fpu.State.Reset produced is written as "reset", because
// Reset runs XSAVE on the host. Feature sets are fixed cpuid.Static values,
// and XSTATE_BV and MXCSR inputs stay clear of bits whose handling depends
// on the host CPU.
func goldenArch(dir string) error {
	cpuid.Initialize()
	fpu.InitHostState()
	if err := createText(filepath.Join(dir, "limits.txt"), archLimits); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "structs_amd64.txt"), archStructsAmd64); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "amd64.txt"), archAmd64); err != nil {
		return err
	}
	return goldenArchArm64(dir)
}

// archErr names an error the way the C# test prints its Errno.
func archErr(err error) string {
	if err == nil {
		return "ok"
	}
	switch err {
	case io.EOF:
		return "EOF"
	case io.ErrUnexpectedEOF:
		return "UnexpectedEOF"
	}
	var n uint32
	var le *gvxerrors.Error
	var se syscall.Errno
	switch {
	case errors.As(err, &le):
		n = uint32(le.Errno())
	case errors.As(err, &se):
		n = uint32(se)
	default:
		return "other:" + err.Error()
	}
	switch n {
	case 1:
		return "EPERM"
	case 5:
		return "EIO"
	case 14:
		return "EFAULT"
	case 22:
		return "EINVAL"
	}
	return fmt.Sprintf("errno%d", n)
}

func archLimits(w *bufio.Writer) {
	for _, lt := range limits.AllLimitTypes {
		fmt.Fprintf(w, "name %d %q %q\n", lt, lt.Name(), lt.Unit())
	}
	fmt.Fprintf(w, "name %d %q %q\n", 16, limits.LimitType(16).Name(), limits.LimitType(16).Unit())
	for _, v := range []uint64{0, 1, 1 << 20, linux.RLimInfinity - 1, linux.RLimInfinity} {
		fmt.Fprintf(w, "conv %d %d %d\n", v, limits.FromLinux(v), limits.ToLinux(v))
	}
	names := make([]string, 0, len(limits.FromLinuxResourceName))
	for k := range limits.FromLinuxResourceName {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(w, "rname %s %d\n", k, limits.FromLinuxResourceName[k])
	}
	for rl := 0; rl < 16; rl++ {
		fmt.Fprintf(w, "res %d %d\n", rl, limits.FromLinuxResource[rl])
	}
	dump := func(tag string, ls *limits.LimitSet) {
		for lt := limits.LimitType(0); lt <= 16; lt++ {
			l := ls.Get(lt)
			fmt.Fprintf(w, "%s %d %d %d\n", tag, lt, l.Cur, l.Max)
		}
	}
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		panic(err)
	}
	dump("init", ls)
	ds, err := limits.NewLinuxDistroLimitSet()
	if err != nil {
		panic(err)
	}
	dump("distro", ds)

	// A sequence of Set calls on one set, then copies.
	s := limits.NewLimitSet()
	r := rand.New(rand.NewPCG(71, 72))
	vals := []uint64{0, 5, 10, 100, limits.Infinity}
	for i := 0; i < 120; i++ {
		lt := limits.LimitType(r.IntN(18))
		v := limits.Limit{Cur: vals[r.IntN(len(vals))], Max: vals[r.IntN(len(vals))]}
		priv := r.IntN(2) == 0
		old, err := s.Set(lt, v, priv)
		fmt.Fprintf(w, "set %d %d %d %t %s %d %d\n", lt, v.Cur, v.Max, priv, archErr(err), old.Cur, old.Max)
		if i%10 == 9 {
			m := vals[r.IntN(len(vals))]
			fmt.Fprintf(w, "capped %d %d %d\n", lt, m, s.GetCapped(lt, m))
		}
		if i%40 == 39 {
			c := s.GetCopy()
			s.SetUnchecked(lt, limits.Limit{Cur: 7, Max: 3})
			dump("copy", c)
		}
	}
	dump("final", s)
}

// archStructLine writes one line in the format of tests/golden/abi/structs.txt.
func archStructLine(w *bufio.Writer, name string, m interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
}) {
	fillExported(reflect.ValueOf(m).Elem(), 0)
	buf := make([]byte, m.SizeBytes())
	m.MarshalBytes(buf)
	fmt.Fprintf(w, "%s %d %s\n", name, m.SizeBytes(), hex.EncodeToString(buf))
}

func archStructsAmd64(w *bufio.Writer) {
	archStructLine(w, "Gvx.Sentry.Arch.Amd64.SignalContext64", &arch.SignalContext64{})
	archStructLine(w, "Gvx.Sentry.Arch.Amd64.UContext64", &arch.UContext64{})
	archStructLine(w, "Gvx.Sentry.Arch.Fpu.Amd64.FPSoftwareFrame", &fpu.FPSoftwareFrame{})
}

// archSafeBV clears the XSTATE_BV bits that the feature set fsID does not
// allow but that some host may support, so SanitizeUser's result does not
// depend on the host CPU. Every XSAVE host supports x87 and SSE.
func archSafeBV(fsID int, bv uint64) uint64 {
	switch fsID {
	case 0:
		return bv &^ 0xe4
	case 1:
		return bv &^ 0xe0
	}
	return bv
}

// archFS describes a fixed feature set by the CPUID leaves it sets.
type archFS struct {
	leaves [][6]uint32 // in.eax, in.ecx, out.eax, out.ebx, out.ecx, out.edx
}

var archFeatureSets = []archFS{
	// No XSAVE: FXSAVE layout, 512 bytes aligned to 16.
	{},
	// XSAVE with x87, SSE, and AVX.
	{leaves: [][6]uint32{{1, 0, 0, 0, 1<<26 | 1<<27, 0}, {0xd, 0, 0x7, 0, 0, 0}}},
	// XSAVE with x87, SSE, AVX, and AVX-512.
	{leaves: [][6]uint32{{1, 0, 0, 0, 1<<26 | 1<<27, 0}, {0xd, 0, 0xe7, 0, 0, 0}}},
}

func (a archFS) featureSet() cpuid.FeatureSet {
	s := cpuid.Static{}
	for _, l := range a.leaves {
		s.Set(cpuid.In{Eax: l[0], Ecx: l[1]}, cpuid.Out{Eax: l[2], Ebx: l[3], Ecx: l[4], Edx: l[5]})
	}
	return s.ToFeatureSet()
}

// archAlignedFP returns an fpu.State of length n in a 64-byte aligned buffer
// large enough for any host XSAVE, filled from seed.
func archAlignedFP(n int, seed uint64) fpu.State {
	buf := make([]byte, 16384+64)
	off := int((64 - uintptr(unsafe.Pointer(&buf[0]))%64) % 64)
	s := fpu.State(buf[off : off+16384])[:n]
	copy(s, patternBytes(n, seed))
	return s
}

// archFPOut is "reset" when s equals a reset state of the same length.
//
// Reset runs XRSTOR and XSAVE on the host, and XSAVE writes XSTATE_BV from
// the XINUSE bits of the moment. They are usually 0, but a context switch
// between the two instructions can leave some set, so two resets need not
// agree on bytes 512 to 519. The comparison ignores them, and the C# side
// models them as 0 (docs/port/divergences.md).
func archFPOut(s fpu.State) string {
	c := archAlignedFP(len(s), 0)
	c.Reset()
	// A state can end inside XSTATE_BV (for example 516 bytes), so mask
	// whatever part of bytes 512 to 519 it holds.
	if len(s) > 512 {
		end := min(len(s), 520)
		copy(c[512:end], s[512:end])
	}
	if bytes.Equal(c, s) {
		return "reset"
	}
	return hex.EncodeToString(s)
}

// archResetTail models the XSTATE_BV that a reset leaves when SignalRestore
// resets the state and then copies a smaller frame over its start (mutation
// 4). Bytes 512 on came from the reset, and sanitizing keeps the header
// beyond XSTATE_BV zero, so XSTATE_BV is the only byte range whose value
// depends on the host XINUSE bits. It is set to the modeled 0.
func archResetTail(s fpu.State, copied int) {
	if copied <= 512 && len(s) >= 520 {
		clear(s[512:520])
	}
}

func archRegsHex(r *linux.PtraceRegs) string {
	buf := make([]byte, r.SizeBytes())
	r.MarshalBytes(buf)
	return hex.EncodeToString(buf)
}

// archMemOut writes the nonzero span of mem; memory starts zeroed.
func archMemOut(mem []byte) string {
	lo, hi := -1, -1
	for i, b := range mem {
		if b != 0 {
			if lo < 0 {
				lo = i
			}
			hi = i
		}
	}
	if lo < 0 {
		return "0 -"
	}
	return fmt.Sprintf("%d %s", lo, hex.EncodeToString(mem[lo:hi+1]))
}

var archSelectors = struct {
	cs, ss, seg, fsgs []uint64
	bases             []uint64
}{
	cs:    []uint64{0x33, 0x23, 0x30, 0x10033},
	ss:    []uint64{0x2b, 0x28, 0x1002b},
	seg:   []uint64{0, 0x2b, 0x28},
	fsgs:  []uint64{0, 0x63, 0x6b, 0x2b, 0x28},
	bases: []uint64{0, 0x1234, 0xffffffff, 0x100000000, 0x7ffffffff000 - 1, 0x7ffffffff000, 1 << 63},
}

func archRandRegs(r *rand.Rand) linux.PtraceRegs {
	var regs linux.PtraceRegs
	p := (*[27]uint64)(unsafe.Pointer(&regs))
	for i := range p {
		p[i] = r.Uint64()
	}
	pick := func(v []uint64) uint64 { return v[r.IntN(len(v))] }
	regs.Cs = pick(archSelectors.cs)
	regs.Ss = pick(archSelectors.ss)
	regs.Ds = pick(archSelectors.seg)
	regs.Es = pick(archSelectors.seg)
	regs.Fs = pick(archSelectors.fsgs)
	regs.Gs = pick(archSelectors.fsgs)
	regs.Fs_base = pick(archSelectors.bases)
	regs.Gs_base = pick(archSelectors.bases)
	return regs
}

// archChunkReader returns at most chunk bytes per Read.
type archChunkReader struct {
	b     []byte
	chunk int
}

func (c *archChunkReader) Read(p []byte) (int, error) {
	if len(c.b) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.chunk, len(c.b))
	copy(p, c.b[:n])
	c.b = c.b[n:]
	return n, nil
}

const archMemSize = 0x10000

func archAmd64(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(81, 82))
	for i, a := range archFeatureSets {
		for _, l := range a.leaves {
			fmt.Fprintf(w, "fs %d %d %d %d %d %d %d\n", i, l[0], l[1], l[2], l[3], l[4], l[5])
		}
	}

	newCtx := func(regs linux.PtraceRegs, fpLen int, seed uint64) *arch.Context64 {
		c := arch.New(arch.AMD64)
		c.Regs.PtraceRegs = regs
		*c.FloatingPointData() = archAlignedFP(fpLen, seed)
		return c
	}

	// Accessors and simple register operations.
	for i := 0; i < 24; i++ {
		regs := archRandRegs(r)
		if i%3 == 0 {
			regs.Rcx = regs.Rip
			regs.R11 = regs.Eflags
			regs.Cs = 0x33
			regs.Ss = 0x2b
			if i%6 == 0 {
				regs.Eflags &^= 1<<16 | 1<<17
			}
		}
		c := newCtx(regs, 516, 1)
		fmt.Fprintf(w, "acc %s\n", archRegsHex(&c.Regs.PtraceRegs))
		args := c.SyscallArgs()
		fmt.Fprintf(w, " vals %d %d %d %d %d %d %d %d %d %t %t\n", c.SyscallNo(), c.Return(), c.IP(), c.Stack(), c.FramePointer(),
			c.TLS(), c.GS(), c.Width(), c.Arch(), c.SingleStep(), c.FullRestore())
		fmt.Fprintf(w, " args")
		for _, a := range args {
			fmt.Fprintf(w, " %d %d %d %d %d %d", a.Value, a.Int(), a.Uint(), a.Int64(), a.SizeT(), a.ModeT())
		}
		fmt.Fprintln(w)
		m, _ := c.RegisterMap()
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(w, " map")
		for _, k := range keys {
			fmt.Fprintf(w, " %s=%d", k, m[k])
		}
		fmt.Fprintln(w)
		v := regs.Rax
		okTLS := c.SetTLS(uintptr(archSelectors.bases[i%len(archSelectors.bases)]))
		okGS := c.SetGS(uintptr(archSelectors.bases[(i+3)%len(archSelectors.bases)]))
		c.SetOldRSeqInterruptedIP(uintptr(v))
		switch i % 4 {
		case 0:
			c.RestartSyscall()
		case 1:
			c.RestartSyscallWithRestartBlock()
		case 2:
			c.SetSingleStep()
		case 3:
			c.ClearSingleStep()
		}
		c.SetReturn(uintptr(v ^ 1))
		c.SetIP(uintptr(v ^ 2))
		c.SetStack(uintptr(v ^ 3))
		fmt.Fprintf(w, " after %t %t %t %s\n", okTLS, okGS, c.SingleStep(), archRegsHex(&c.Regs.PtraceRegs))
		f := c.Fork()
		fmt.Fprintf(w, " fork %s %t\n", archRegsHex(&f.Regs.PtraceRegs), bytes.Equal((*f.FloatingPointData())[:516], *c.FloatingPointData()))
	}

	// ptrace general registers.
	for i := 0; i < 60; i++ {
		cur := archRandRegs(r)
		c := newCtx(cur, 516, 2)
		var out bytes.Buffer
		n, err := c.PtraceGetRegs(&out)
		fmt.Fprintf(w, "getregs %s %d %s %s\n", archRegsHex(&cur), n, archErr(err), hex.EncodeToString(out.Bytes()))
		in := archRandRegs(r)
		buf := make([]byte, in.SizeBytes())
		in.MarshalBytes(buf)
		cut := len(buf)
		switch i % 10 {
		case 7:
			cut = 100
		case 8:
			cut = 0
		}
		n, err = c.PtraceSetRegs(&archChunkReader{b: buf[:cut], chunk: 50})
		fmt.Fprintf(w, "setregs %s %d %d %s %s\n", hex.EncodeToString(buf), cut, n, archErr(err), archRegsHex(&c.Regs.PtraceRegs))
	}

	// PEEKUSER and POKEUSER.
	for _, addr := range []uintptr{0, 8, 136, 160, 192, 200, 208, 216, 224, 920, 928, 3} {
		cur := archRandRegs(r)
		c := newCtx(cur, 516, 3)
		v, err := c.PtracePeekUser(addr)
		val := uint64(0)
		if err == nil {
			val = uint64(c.Value(v))
		}
		data := uintptr(r.Uint64())
		if addr == 136 || addr == 160 {
			data = 0x33
		}
		perr := c.PtracePokeUser(addr, data)
		fmt.Fprintf(w, "peekpoke %s %d %s %d %d %s %s\n", archRegsHex(&cur), addr, archErr(err), val, data, archErr(perr), archRegsHex(&c.Regs.PtraceRegs))
	}

	// GETREGSET and SETREGSET for every register set.
	for i := 0; i < 48; i++ {
		cur := archRandRegs(r)
		fpLen := []int{516, 836, 2700}[i%3]
		c := newCtx(cur, fpLen, uint64(10+i))
		fsID := i % len(archFeatureSets)
		fs := archFeatureSets[fsID].featureSet()
		regset := []uintptr{1, 2, 0x202, 3}[(i/3)%4]
		maxlen := []int{0, 1, 100, 216, 511, 512, 575, 576}[i%8]
		if fsID == 0 && regset == 0x202 && i%2 == 0 {
			// Without XSAVE the area is 512 bytes, so any maxlen is host independent.
			maxlen = 4096
		}
		var out bytes.Buffer
		n, err := c.PtraceGetRegSet(regset, &out, maxlen, fs)
		fmt.Fprintf(w, "getregset %s %s %d %d %d %d %s %s\n", archRegsHex(&cur), hex.EncodeToString(*c.FloatingPointData()), fsID, regset, maxlen, n, archErr(err), hex.EncodeToString(out.Bytes()))
		// Set with an input that may carry reserved bits.
		in := patternBytes(600, uint64(100+i))
		le := hostarch.ByteOrder
		le.PutUint32(in[24:], []uint32{0x1f80, 0xfffd1fc0, 0x1fbf, 0}[i%4])
		le.PutUint64(in[512:], archSafeBV(fsID, []uint64{0x3, 0x7, 0x20003, 0x40007, 0x208, 0x8}[i%6]))
		if regset == 1 {
			regs := archRandRegs(r)
			regs.MarshalBytes(in)
		}
		inLen := []int{600, 300, 216}[i%3]
		n, err = c.PtraceSetRegSet(regset, &archChunkReader{b: in[:inLen], chunk: 64}, maxlen, fs)
		fmt.Fprintf(w, "setregset %s %d %d %s %s %s\n", hex.EncodeToString(in[:inLen]), maxlen, n, archErr(err), archRegsHex(&c.Regs.PtraceRegs), hex.EncodeToString(*c.FloatingPointData()))
	}

	// SanitizeUser with host-independent inputs.
	for i := 0; i < 24; i++ {
		fsID := i % len(archFeatureSets)
		fs := archFeatureSets[fsID].featureSet()
		n := []int{516, 576, 836}[i%3]
		s := archAlignedFP(n, uint64(200+i))
		le := hostarch.ByteOrder
		le.PutUint32(s[24:], []uint32{0x1f80, 0xfffd1fc0, 0xfff9ffff}[i%3])
		if n >= 576 {
			bv := []uint64{0x3, 0x7, 0xe7, 0x20003, 0x80000000_00000007, 0x208, 0x18, 0x3 | 1<<40}[i%8]
			le.PutUint64(s[512:], archSafeBV(fsID, bv))
		}
		in := hex.EncodeToString(s)
		err := s.SanitizeUser(fs)
		es := "ok"
		if err != nil {
			es = err.Error()
		}
		fmt.Fprintf(w, "sanitize %d %s %q %s\n", fsID, in, es, hex.EncodeToString(s))
	}

	// GETFPREGS and SETFPREGS directly.
	for i := 0; i < 8; i++ {
		s := archAlignedFP(516, uint64(300+i))
		maxlen := []int{511, 512, 4096, 0}[i%4]
		var out bytes.Buffer
		n, err := s.PtraceGetFPRegs(&out, maxlen)
		fmt.Fprintf(w, "getfp %s %d %d %s %s\n", hex.EncodeToString(s), maxlen, n, archErr(err), hex.EncodeToString(out.Bytes()))
		in := patternBytes(512, uint64(400+i))
		hostarch.ByteOrder.PutUint32(in[24:], 0xfffd1fc0)
		n, err = s.PtraceSetFPRegs(&archChunkReader{b: in[:[]int{512, 400}[i%2]], chunk: 100}, maxlen)
		fmt.Fprintf(w, "setfp %s %d %s %s\n", hex.EncodeToString(in[:[]int{512, 400}[i%2]]), n, archErr(err), hex.EncodeToString(s))
	}

	archAmd64Signals(w, r, newCtx)
	archStackLoads(w)
	archMmap(w)
}

func archSigInfo(r *rand.Rand, signo int32) linux.SignalInfo {
	var info linux.SignalInfo
	b := patternBytes(info.SizeBytes(), r.Uint64())
	info.UnmarshalBytes(b)
	info.Signo = signo
	info.Code = []int32{0, 1, 2, -6, 0x30002}[r.IntN(5)]
	return info
}

func archSigHex(m interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
}) string {
	buf := make([]byte, m.SizeBytes())
	m.MarshalBytes(buf)
	return hex.EncodeToString(buf)
}

func archAmd64Signals(w *bufio.Writer, r *rand.Rand, newCtx func(linux.PtraceRegs, int, uint64) *arch.Context64) {
	accesses := []hostarch.AccessType{{}, hostarch.Read, hostarch.Write, hostarch.Execute, hostarch.ReadWrite, hostarch.AnyAccess}
	for i := 0; i < 64; i++ {
		regs := archRandRegs(r)
		regs.Cs = 0x33
		regs.Ss = 0x2b
		fpLen := []int{516, 836, 2700, 1028}[i%4]
		fsID := []int{0, 1, 2}[i%3]
		fs := archFeatureSets[fsID].featureSet()
		c := newCtx(regs, fpLen, uint64(500+i))
		// The FP state must be a valid XSAVE image for the restore to keep it.
		fp := *c.FloatingPointData()
		hostarch.ByteOrder.PutUint32(fp[24:], 0x1f80)
		if len(fp) >= 576 {
			hostarch.ByteOrder.PutUint64(fp[512:], []uint64{0x3, 0x7, 0x7, 0xe7}[fsID+(i/3)%2])
			if fsID < 2 {
				hostarch.ByteOrder.PutUint64(fp[512:], []uint64{0x3, 0x7}[(i/3)%2])
			}
			if fsID == 0 {
				hostarch.ByteOrder.PutUint64(fp[512:], 0x3)
			}
			clear(fp[520:576])
		}
		mem := make([]byte, archMemSize)
		sp := hostarch.Addr([]uint64{0xf000, 0xeff8, 0xe123, 0x2000, 0x900}[i%5])
		alt := linux.SignalStack{Addr: 0x8000, Size: 0x4000, Flags: []uint32{linux.SS_DISABLE, 0, 0, linux.SS_ONSTACK}[i%4]}
		if i%8 == 5 {
			sp = hostarch.Addr(alt.Addr + alt.Size)
		}
		if i%8 == 6 {
			alt.Size = 0x500
			sp = hostarch.Addr(alt.Addr + alt.Size)
		}
		act := linux.SigAction{Handler: r.Uint64(), Restorer: r.Uint64(), Mask: linux.SignalSet(r.Uint64())}
		act.Flags = linux.SA_RESTORER
		if i%7 == 3 {
			act.Flags = 0
		}
		if i%2 == 1 {
			act.Flags |= linux.SA_ONSTACK
		}
		signo := []int32{int32(linux.SIGSEGV), int32(linux.SIGBUS), int32(linux.SIGUSR1), int32(linux.SIGSEGV)}[i%4]
		info := archSigInfo(r, signo)
		sigset := linux.SignalSet(r.Uint64())
		at := accesses[i%len(accesses)]
		c.SetFaultAccess(at)
		st := &arch.Stack{Arch: c, IO: &usermem.BytesIO{Bytes: mem}, Bottom: sp}
		fmt.Fprintf(w, "sig %s %d %s %d %d %d %d %d %d %d %d %d %s %d %t %t %t\n", archRegsHex(&regs), fpLen, hex.EncodeToString(fp), fsID, sp,
			alt.Addr, alt.Flags, alt.Size, act.Handler, act.Flags, act.Restorer, act.Mask, archSigHex(&info), sigset, at.Read, at.Write, at.Execute)
		err := c.SignalSetup(st, &act, &info, &alt, sigset, fs)
		fmt.Fprintf(w, " setup %s %d %s %s %s\n", archErr(err), st.Bottom, archRegsHex(&c.Regs.PtraceRegs), archSigHex(&info), archFPOut(*c.FloatingPointData()))
		fmt.Fprintf(w, " mem %s\n", archMemOut(mem))
		if err != nil {
			continue
		}
		// Edit the frame as a handler might, then return from the handler.
		ucAddr := int(c.Regs.Rsp + 8)
		fpAddr := int(hostarch.ByteOrder.Uint64(mem[ucAddr+40+184:]))
		mut := i % 9
		switch mut {
		case 1: // eflags and cs
			hostarch.ByteOrder.PutUint64(mem[ucAddr+40+136:], 0xffffffffffffffff)
			hostarch.ByteOrder.PutUint16(mem[ucAddr+40+144:], 0x10)
		case 2: // no FP state
			hostarch.ByteOrder.PutUint64(mem[ucAddr+40+184:], 0)
		case 3: // bad magic
			hostarch.ByteOrder.PutUint32(mem[fpAddr+464:], 0)
		case 4: // smaller xstate
			hostarch.ByteOrder.PutUint32(mem[fpAddr+464+16:], 512)
		case 5: // unsupported xfeature
			if fpLen >= 580 {
				hostarch.ByteOrder.PutUint64(mem[fpAddr+512:], 0x20003)
			}
		case 6: // reserved MXCSR bits and ignored xfeatures
			hostarch.ByteOrder.PutUint32(mem[fpAddr+24:], 0xfffd1fc0)
			if fpLen >= 580 {
				hostarch.ByteOrder.PutUint64(mem[fpAddr+512:], 0x203)
				hostarch.ByteOrder.PutUint64(mem[fpAddr+520:], 0xffff)
			}
		case 7: // FP state out of range
			hostarch.ByteOrder.PutUint64(mem[ucAddr+40+184:], archMemSize-100)
		case 8: // xstate size above extended size
			hostarch.ByteOrder.PutUint32(mem[fpAddr+464+4:], 600)
		}
		*c.FloatingPointData() = archAlignedFP(fpLen, uint64(900+i))
		c.Regs.Eflags = r.Uint64()
		st.Bottom = hostarch.Addr(ucAddr)
		if i%11 == 10 {
			st.Bottom = archMemSize - 200
		}
		fmt.Fprintf(w, " restore %d %d %d %s %s\n", mut, st.Bottom, c.Regs.Eflags, hex.EncodeToString(*c.FloatingPointData()), archMemOut(mem))
		set, stack, err := c.SignalRestore(st, true, fs)
		if mut == 4 && err == nil {
			archResetTail(*c.FloatingPointData(), 512)
		}
		fmt.Fprintf(w, " restored %s %d %d %d %d %d %s %s\n", archErr(err), set, stack.Addr, stack.Flags, stack.Size, st.Bottom,
			archRegsHex(&c.Regs.PtraceRegs), archFPOut(*c.FloatingPointData()))
	}
}

// archStackLoads drives Stack.Load.
func archStackLoads(w *bufio.Writer) {
	cases := []struct {
		bottom    uint64
		args, env []string
		aux       int
	}{
		{0x10000, []string{"/bin/true"}, nil, 0},
		{0xfff3, []string{"ls", "-l", "/"}, []string{"PATH=/bin", "HOME=/"}, 3},
		{0xf00f, nil, []string{"A=1"}, 1},
		{0xe008, []string{"", "x"}, []string{""}, 5},
		{0x8000, []string{"a\xffb", "c"}, []string{"D=\x00e"}, 2},
		{0x30, []string{"toolong"}, nil, 0},
		{0x100, []string{"a", "b"}, []string{"C=d"}, 4},
	}
	for _, tc := range cases {
		c := arch.New(arch.AMD64)
		mem := make([]byte, archMemSize)
		st := &arch.Stack{Arch: c, IO: &usermem.BytesIO{Bytes: mem}, Bottom: hostarch.Addr(tc.bottom)}
		var aux arch.Auxv
		for k := 0; k < tc.aux; k++ {
			aux = append(aux, arch.AuxEntry{Key: uint64(k*7 + 3), Value: hostarch.Addr(0x1000*k + 0x77)})
		}
		fmt.Fprintf(w, "load %d %d", tc.bottom, len(tc.args))
		for _, a := range tc.args {
			fmt.Fprintf(w, " %s", hex.EncodeToString([]byte(a)))
		}
		fmt.Fprintf(w, " %d", len(tc.env))
		for _, e := range tc.env {
			fmt.Fprintf(w, " %s", hex.EncodeToString([]byte(e)))
		}
		fmt.Fprintf(w, " %d\n", tc.aux)
		l, err := st.Load(tc.args, tc.env, aux)
		fmt.Fprintf(w, " loaded %s %d %d %d %d %d %s\n", archErr(err), l.ArgvStart, l.ArgvEnd, l.EnvvStart, l.EnvvEnd, st.Bottom, archMemOut(mem))
	}
}

// archRandStream is the byte stream that replaces pkg/rand.Reader.
func archRandStream() []byte { return patternBytes(1<<14, 91) }

func archMmap(w *bufio.Writer) {
	stream := archRandStream()
	old := gvxrand.Reader
	gvxrand.Reader = bytes.NewReader(stream)
	defer func() { gvxrand.Reader = old }()
	c := arch.New(arch.AMD64)
	for _, tc := range []struct{ min, max, stack uint64 }{
		{0, 1 << 47, 8 << 20},
		{0x10000, 0x7ffffffff000, limits.Infinity},
		{0x1001, 0x7fffffffe123, 1 << 30},
		{0, 1 << 47, 1 << 46},
		{0, 0x800000000000, 64 << 30},
		{0, 0x7f0000000000, 8 << 20},
		{0, 0x200000000000, 8 << 20},
		{^uint64(0), 1 << 47, 0},
		{0x5000, 0x4000, 0},
		{0x10000, 0x7e0000000000, 1 << 20},
	} {
		ls := limits.NewLimitSet()
		ls.SetUnchecked(limits.Stack, limits.Limit{Cur: tc.stack, Max: limits.Infinity})
		l, err := c.NewMmapLayout(hostarch.Addr(tc.min), hostarch.Addr(tc.max), ls)
		pie := hostarch.Addr(0)
		if err == nil {
			pie = c.PIELoadAddress(l)
		}
		fmt.Fprintf(w, "mmap %d %d %d %s %d %d %d %d %d %d %d\n", tc.min, tc.max, tc.stack, archErr(err), l.MinAddr, l.MaxAddr,
			l.BottomUpBase, l.TopDownBase, l.DefaultDirection, l.MaxStackRand, pie)
	}
	fmt.Fprintf(w, "stream %s\n", hex.EncodeToString(stream))
}
