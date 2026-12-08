//go:build ignore

// This file is not part of the oracle build. oracle/golden_archarm.go
// copies it next to the arm64 sources of .references/pkg/sentry/arch into a
// temporary main package, so it reaches the unexported helpers.

package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
	"unicode"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	gvxerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/hostarch"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/usermem"
)

const memSize = 0x10000

func main() {
	dir := os.Args[1]
	write(filepath.Join(dir, "structs_arm64.txt"), emitStructs)
	write(filepath.Join(dir, "arm64.txt"), emitArm64)
}

func write(p string, fn func(w *bufio.Writer)) {
	f, err := os.Create(p)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

// patternBytes and the fill rule match oracle/golden.go and golden_abi.go.
func patternBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func abiPattern(off uintptr) byte { return byte(off*31 + 7) }

func fillExported(v reflect.Value, base uintptr) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Name == "_" || !unicode.IsUpper(rune(f.Name[0])) || f.Type.Size() == 0 {
			continue
		}
		fillValue(v.Field(i), base+f.Offset)
	}
}

func fillValue(v reflect.Value, off uintptr) {
	switch v.Kind() {
	case reflect.Struct:
		fillExported(v, off)
	case reflect.Array:
		es := v.Type().Elem().Size()
		for j := range v.Len() {
			fillValue(v.Index(j), off+uintptr(j)*es)
		}
	default:
		p := unsafe.Pointer(v.UnsafeAddr())
		for k := uintptr(0); k < v.Type().Size(); k++ {
			*(*byte)(unsafe.Add(p, k)) = abiPattern(off + k)
		}
	}
}

type marshaller interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
}

func structLine(w *bufio.Writer, name string, m marshaller) {
	fillExported(reflect.ValueOf(m).Elem(), 0)
	fmt.Fprintf(w, "%s %d %s\n", name, m.SizeBytes(), hexOf(m))
}

func hexOf(m marshaller) string {
	buf := make([]byte, m.SizeBytes())
	m.MarshalBytes(buf)
	return hex.EncodeToString(buf)
}

func emitStructs(w *bufio.Writer) {
	structLine(w, "Gvx.Sentry.Arch.Arm64.SignalContext64", &SignalContext64{})
	structLine(w, "Gvx.Sentry.Arch.Arm64.UContext64", &UContext64{})
	structLine(w, "Gvx.Sentry.Arch.Arm64.FpsimdContext", &FpsimdContext{})
	structLine(w, "Gvx.Sentry.Arch.Arm64.Aarch64Ctx", &aarch64Ctx{})
}

func errName(err error) string {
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

func regsHex(c *Context64) string {
	return fmt.Sprintf("%s %d %d", hexOf(&c.Regs.PtraceRegs), c.Regs.TPIDR_EL0, c.OrigR0)
}

func memOut(mem []byte) string {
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

type chunkReader struct {
	b     []byte
	chunk int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.b) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.chunk, len(c.b))
	copy(p, c.b[:n])
	c.b = c.b[n:]
	return n, nil
}

var pstates = []uint64{0, 0x3c5, 0x80000000, 0xf0000000, 0x10, 0x200, 0x1c0, 0xffffffffffffffff, 0x60000000 | 0x1000, 0x4}

func randCtx(r *rand.Rand, seed uint64) *Context64 {
	c := New(ARM64)
	for i := range c.Regs.Regs {
		c.Regs.Regs[i] = r.Uint64()
	}
	c.Regs.Sp = r.Uint64()
	c.Regs.Pc = r.Uint64()
	c.Regs.Pstate = pstates[r.IntN(len(pstates))]
	c.Regs.TPIDR_EL0 = r.Uint64()
	c.OrigR0 = r.Uint64()
	copy(c.fpState, patternBytes(len(c.fpState), seed))
	return c
}

func randPtraceRegs(r *rand.Rand) []byte {
	var p PtraceRegs
	for i := range p.Regs {
		p.Regs[i] = r.Uint64()
	}
	p.Sp = r.Uint64()
	p.Pc = r.Uint64()
	p.Pstate = pstates[r.IntN(len(pstates))]
	buf := make([]byte, p.SizeBytes())
	p.MarshalBytes(buf)
	return buf
}

func emitArm64(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(181, 182))

	for i := 0; i < 16; i++ {
		c := randCtx(r, uint64(i))
		fmt.Fprintf(w, "acc %s\n", regsHex(c))
		fmt.Fprintf(w, " vals %d %d %d %d %d %d %d %d %d %t %t\n", c.SyscallNo(), c.Return(), c.IP(), c.Stack(), c.FramePointer(),
			c.TLS(), c.GS(), c.Width(), c.Arch(), c.SingleStep(), c.FullRestore())
		c.SyscallSaveOrig()
		fmt.Fprintf(w, " args")
		for _, a := range c.SyscallArgs() {
			fmt.Fprintf(w, " %d", a.Value)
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
		v := r.Uint64()
		okTLS := c.SetTLS(uintptr(v))
		okGS := c.SetGS(uintptr(v))
		c.SetOldRSeqInterruptedIP(uintptr(v ^ 4))
		c.Regs.Regs[0] = v ^ 5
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
		c.SetIP(uintptr(v ^ 2))
		c.SetStack(uintptr(v ^ 3))
		fmt.Fprintf(w, " after %t %t %t %s\n", okTLS, okGS, c.SingleStep(), regsHex(c))
		pv, perr := c.PtracePeekUser(8)
		fmt.Fprintf(w, " peek %d %s %s\n", c.Value(pv), errName(perr), errName(c.PtracePokeUser(8, 9)))
		f := c.Fork()
		fmt.Fprintf(w, " fork %s %t %d\n", regsHex(f), bytes.Equal(f.fpState, c.fpState), len(f.fpState))
	}

	for i := 0; i < 40; i++ {
		c := randCtx(r, uint64(50+i))
		before := regsHex(c)
		var out bytes.Buffer
		n, err := c.PtraceGetRegs(&out)
		fmt.Fprintf(w, "getregs %s %d %s %s\n", before, n, errName(err), hex.EncodeToString(out.Bytes()))
		in := randPtraceRegs(r)
		cut := []int{272, 272, 272, 100, 0}[i%5]
		if i%2 == 0 {
			n, err = c.PtraceSetRegs(&chunkReader{b: in[:cut], chunk: 40})
		} else {
			maxlen := []int{272, 271, 4096}[i%3]
			n, err = c.PtraceSetRegSet([]uintptr{1, 2, 0x401}[(i/2)%3], &chunkReader{b: in[:cut], chunk: 40}, maxlen, cpuid.FeatureSet{})
			fmt.Fprintf(w, " regset %d %d\n", []uintptr{1, 2, 0x401}[(i/2)%3], maxlen)
		}
		fmt.Fprintf(w, "setregs %s %d %d %s %s\n", hex.EncodeToString(in), cut, n, errName(err), regsHex(c))
		maxlen := []int{0, 1, 100, 271, 272, 4096}[i%6]
		regset := []uintptr{1, 2, 0x401}[i%3]
		out.Reset()
		n, err = c.PtraceGetRegSet(regset, &out, maxlen, cpuid.FeatureSet{})
		fmt.Fprintf(w, "getregset %d %d %d %s %s\n", regset, maxlen, n, errName(err), hex.EncodeToString(out.Bytes()))
	}

	for _, p := range append(pstates, 0x20000000_0cdfe020, 0x5, 0x1) {
		regs := Registers{}
		regs.Pstate = p
		ok := regs.validRegs()
		fmt.Fprintf(w, "valid %d %t %d %t\n", p, ok, regs.Pstate, regs.userMode())
	}

	for _, ts := range []uint64{0, 1 << 38, 1 << 39, 1<<39 + 1, 1<<48 - 0x1000, 1 << 48, 1 << 51, 1 << 52, 1 << 63} {
		fmt.Fprintf(w, "tasksize %d %d\n", ts, layoutTaskSize(uintptr(ts)))
	}

	emitSignals(w, r)
	emitMmap(w)
}

func sigInfo(r *rand.Rand, signo int32) linux.SignalInfo {
	var info linux.SignalInfo
	info.UnmarshalBytes(patternBytes(info.SizeBytes(), r.Uint64()))
	info.Signo = signo
	info.Code = []int32{0, 1, 2, -6, 0x30002}[r.IntN(5)]
	return info
}

func emitSignals(w *bufio.Writer, r *rand.Rand) {
	accesses := []hostarch.AccessType{{}, hostarch.Read, hostarch.Write, hostarch.Execute, hostarch.ReadWrite, hostarch.AnyAccess}
	for i := 0; i < 48; i++ {
		c := randCtx(r, uint64(500+i))
		c.Regs.Pstate = []uint64{0, 0x60000000, 0x3c5}[i%3]
		if i%9 == 4 {
			// A short FP state has no body to copy.
			c.fpState = c.fpState[:100]
		}
		mem := make([]byte, memSize)
		sp := hostarch.Addr([]uint64{0xf000, 0xeff8, 0xe123, 0x2000, 0x300}[i%5])
		alt := linux.SignalStack{Addr: 0x8000, Size: 0x4000, Flags: []uint32{linux.SS_DISABLE, 0, 0, linux.SS_ONSTACK}[i%4]}
		if i%8 == 5 {
			sp = hostarch.Addr(alt.Addr + alt.Size)
		}
		if i%8 == 6 {
			alt.Size = 0x500
			sp = hostarch.Addr(alt.Addr + alt.Size)
		}
		act := linux.SigAction{Handler: r.Uint64(), Restorer: r.Uint64(), Mask: linux.SignalSet(r.Uint64()), Flags: linux.SA_RESTORER}
		if i%2 == 1 {
			act.Flags |= linux.SA_ONSTACK
		}
		signo := []int32{int32(linux.SIGSEGV), int32(linux.SIGBUS), int32(linux.SIGUSR1), int32(linux.SIGSEGV)}[i%4]
		info := sigInfo(r, signo)
		sigset := linux.SignalSet(r.Uint64())
		at := accesses[i%len(accesses)]
		c.SetFaultAccess(at)
		st := &Stack{Arch: c, IO: &usermem.BytesIO{Bytes: mem}, Bottom: sp}
		fmt.Fprintf(w, "sig %s %d %s %d %d %d %d %d %d %d %d %s %d %t %t %t\n", regsHex(c), len(c.fpState), hex.EncodeToString(c.fpState), sp,
			alt.Addr, alt.Flags, alt.Size, act.Handler, act.Flags, act.Restorer, act.Mask, hexOf(&info), sigset, at.Read, at.Write, at.Execute)
		err := c.SignalSetup(st, &act, &info, &alt, sigset, cpuid.FeatureSet{})
		fmt.Fprintf(w, " setup %s %d %s %s %d %s %d\n", errName(err), st.Bottom, regsHex(c), hexOf(&info), len(c.sigFPState),
			hex.EncodeToString(c.fpState), len(c.fpState))
		fmt.Fprintf(w, " mem %s\n", memOut(mem))
		if err != nil {
			continue
		}
		ucAddr := int(c.Regs.Sp)
		mc := ucAddr + 176
		mut := i % 7
		switch mut {
		case 1: // edit registers and the FP record
			hostarch.ByteOrder.PutUint64(mem[mc+264:], 0x1234)
			hostarch.ByteOrder.PutUint64(mem[mc+8+8*7:], 0x5678)
			hostarch.ByteOrder.PutUint32(mem[mc+288+8:], 0xabcd)
			hostarch.ByteOrder.PutUint64(mem[mc+288+16+8*5:], 0x9999)
		case 2: // invalid pstate
			hostarch.ByteOrder.PutUint64(mem[mc+272:], 0x3c5)
		case 3: // bad fpsimd magic
			hostarch.ByteOrder.PutUint32(mem[mc+288:], 0)
		case 4: // bad fpsimd size
			hostarch.ByteOrder.PutUint32(mem[mc+288+4:], 0x200)
		case 5: // reserved pstate bits
			hostarch.ByteOrder.PutUint64(mem[mc+272:], 0x20000000_0cdfe020)
		}
		c.Regs.Regs[7] = r.Uint64()
		st.Bottom = hostarch.Addr(ucAddr)
		if i%11 == 10 {
			st.Bottom = memSize - 200
		}
		if i%13 == 12 {
			c.sigFPState = nil
		}
		copy(c.fpState, patternBytes(len(c.fpState), uint64(900+i)))
		fmt.Fprintf(w, " restore %d %d %d %d %s %s\n", mut, st.Bottom, c.Regs.Regs[7], len(c.sigFPState), hex.EncodeToString(c.fpState), memOut(mem))
		set, stack, err := c.SignalRestore(st, true, cpuid.FeatureSet{})
		fmt.Fprintf(w, " restored %s %d %d %d %d %d %s %d %s\n", errName(err), set, stack.Addr, stack.Flags, stack.Size, st.Bottom,
			regsHex(c), len(c.sigFPState), hex.EncodeToString(c.fpState))
	}
}

func emitMmap(w *bufio.Writer) {
	stream := patternBytes(1<<14, 191)
	gvxrand.Reader = bytes.NewReader(stream)
	c := New(ARM64)
	for _, ts := range []uint64{1 << 48, 1 << 39, 1 << 52, 1<<47 + 5, 1 << 38} {
		err := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("%v", p)
				}
			}()
			ConfigureAddressSpace(uintptr(ts))
			return nil
		}()
		if err != nil {
			fmt.Fprintf(w, "config %d %q\n", ts, err.Error())
			continue
		}
		fmt.Fprintf(w, "config %d ok\n", ts)
		for _, tc := range []struct{ min, max, stack uint64 }{
			{0, 1 << 48, 8 << 20},
			{0x10000, 1 << 52, limits.Infinity},
			{0x1001, 0x7fffffffe123, 1 << 30},
			{0, 1 << 39, 1 << 36},
			{0, 0x4000000000, 8 << 20},
			{0, 0xfff000000000, 64 << 30},
			{^uint64(0), 1 << 47, 0},
			{0x5000, 0x4000, 0},
		} {
			if tc.max < 1<<44 && layoutTaskSize(uintptr(ts)) != 1<<39 {
				continue
			}
			ls := limits.NewLimitSet()
			ls.SetUnchecked(limits.Stack, limits.Limit{Cur: tc.stack, Max: limits.Infinity})
			l, err := c.NewMmapLayout(hostarch.Addr(tc.min), hostarch.Addr(tc.max), ls)
			pie := hostarch.Addr(0)
			if err == nil {
				pie = c.PIELoadAddress(l)
			}
			fmt.Fprintf(w, "mmap %d %d %d %s %d %d %d %d %d %d %d\n", tc.min, tc.max, tc.stack, errName(err), l.MinAddr, l.MaxAddr,
				l.BottomUpBase, l.TopDownBase, l.DefaultDirection, l.MaxStackRand, pie)
		}
	}
	fmt.Fprintf(w, "stream %s\n", hex.EncodeToString(stream))
}
