//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/systrapwin.go
// copies it next to .references/pkg/sentry/platform/systrap/nt_windows.go
// into a temporary main package on a Windows host, so it calls the engine's
// own placeholder, view, and thread wrappers. No host address reaches the
// output: addresses print relative to the reserved window.

package main

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	systrapwinBlock     = 0x10000
	systrapwinSecCommit = 0x8000000
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	if err := systrapwinEmit(w); err != nil {
		fmt.Fprintf(os.Stderr, "systrapwin: %v\n", err)
		os.Exit(1)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func systrapwinEmit(w *bufio.Writer) error {
	if err := systrapwinViews(w); err != nil {
		return err
	}
	if err := systrapwinContext(w); err != nil {
		return err
	}
	if err := systrapwinWorkingSet(w); err != nil {
		return err
	}
	fmt.Fprintf(w, "flushwb %t\n", procFlushProcessWriteBuffers.Find() == nil)
	procFlushProcessWriteBuffers.Call()
	for _, st := range []uint32{0xC0000005, 0xC0000008, 0xC000000D, 0x80000003, 0xC0000022, 0xC0000018, 0xDEAD0001} {
		fmt.Fprintf(w, "nterr %q\n", (&ntError{Op: "NtTest", Status: st}).Error())
	}
	fmt.Fprintf(w, "ntcheck %t %t %t\n", ntCheck("x", 0) == nil, ntCheck("x", 0x103) == nil, ntCheck("x", 0x80000003) == nil)
	return nil
}

// systrapwinQuery prints VirtualQuery of base+off relative to base.
func systrapwinQuery(w *bufio.Writer, tag string, base, off uintptr) error {
	var mbi windows.MemoryBasicInformation
	if err := windows.VirtualQuery(base+off, &mbi, unsafe.Sizeof(mbi)); err != nil {
		return fmt.Errorf("VirtualQuery: %w", err)
	}
	rel := func(a uintptr) string {
		if a == 0 {
			return "-"
		}
		return fmt.Sprintf("%x", a-base)
	}
	fmt.Fprintf(w, "query %s %x %s %s %x %x %x %x %x\n", tag, off, rel(mbi.BaseAddress), rel(mbi.AllocationBase), mbi.RegionSize, mbi.State, mbi.Protect, mbi.Type, mbi.AllocationProtect)
	return nil
}

func systrapwinQueryAll(w *bufio.Writer, tag string, base uintptr) error {
	for off := uintptr(0); off < 4*systrapwinBlock; off += systrapwinBlock {
		if err := systrapwinQuery(w, tag, base, off); err != nil {
			return err
		}
	}
	return nil
}

// systrapwinViews reserves a window of four blocks as one placeholder, splits
// out the middle two, maps one section offset into both with different
// protections, and folds the window back.
func systrapwinViews(w *bufio.Writer) error {
	cur := windows.CurrentProcess()
	size := uintptr(4 * systrapwinBlock)
	// Find a free window, then reserve it as one placeholder.
	base, err := windows.VirtualAlloc(0, size, windows.MEM_RESERVE, windows.PAGE_NOACCESS)
	if err != nil {
		return err
	}
	if err := windows.VirtualFree(base, 0, windows.MEM_RELEASE); err != nil {
		return err
	}
	if err := virtualAllocPlaceholder(cur, base, size); err != nil {
		return err
	}
	if err := systrapwinQueryAll(w, "placeholder", base); err != nil {
		return err
	}
	if err := splitPlaceholder(cur, base+systrapwinBlock, systrapwinBlock); err != nil {
		return err
	}
	if err := splitPlaceholder(cur, base+2*systrapwinBlock, systrapwinBlock); err != nil {
		return err
	}
	if err := systrapwinQueryAll(w, "split", base); err != nil {
		return err
	}
	sec, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_EXECUTE_READWRITE|systrapwinSecCommit, 0, uint32(size), nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(sec)
	if err := mapViewIntoPlaceholder(sec, cur, base+systrapwinBlock, systrapwinBlock, 2*systrapwinBlock, windows.PAGE_READWRITE); err != nil {
		return err
	}
	if err := mapViewIntoPlaceholder(sec, cur, base+2*systrapwinBlock, systrapwinBlock, 2*systrapwinBlock, windows.PAGE_EXECUTE_READ); err != nil {
		return err
	}
	if err := systrapwinQueryAll(w, "mapped", base); err != nil {
		return err
	}
	local, err := windows.MapViewOfFile(sec, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, size)
	if err != nil {
		return err
	}
	all := unsafe.Slice((*byte)(unsafe.Pointer(local)), size)
	rw := unsafe.Slice((*byte)(unsafe.Pointer(base+systrapwinBlock)), systrapwinBlock)
	rx := unsafe.Slice((*byte)(unsafe.Pointer(base+2*systrapwinBlock)), systrapwinBlock)
	rw[5] = 0xab
	all[2*systrapwinBlock+6] = 0xcd
	fmt.Fprintf(w, "alias %x %x %x %x\n", all[2*systrapwinBlock+5], rx[5], rw[6], rx[6])
	if err := windows.UnmapViewOfFile(local); err != nil {
		return err
	}
	fmt.Fprintf(w, "flushic %v\n", flushInstructionCache(cur, base+2*systrapwinBlock, systrapwinBlock))
	if err := unmapViewToPlaceholder(cur, base+systrapwinBlock); err != nil {
		return err
	}
	if err := unmapViewToPlaceholder(cur, base+2*systrapwinBlock); err != nil {
		return err
	}
	if err := systrapwinQueryAll(w, "unmapped", base); err != nil {
		return err
	}
	if err := coalescePlaceholders(cur, base, size); err != nil {
		return err
	}
	if err := systrapwinQueryAll(w, "coalesced", base); err != nil {
		return err
	}
	return windows.VirtualFree(base, 0, windows.MEM_RELEASE)
}

// systrapwinContext round trips registers through GetThreadContext and
// SetThreadContext on a suspended thread that never runs.
func systrapwinContext(w *bufio.Writer) error {
	start, err := dbgBreakPointAddr()
	if err != nil {
		return err
	}
	h, err := ntCreateThreadEx(windows.CurrentProcess(), start, true)
	if err != nil {
		return err
	}
	defer func() {
		ntTerminateThread(h)
		windows.WaitForSingleObject(h, windows.INFINITE)
		windows.CloseHandle(h)
	}()
	var size, offFlags, offPC, offX, offPS uintptr
	var flags, step, nregs uint32
	switch runtime.GOARCH {
	case "amd64":
		size, offFlags, offPC, offX, offPS = 1232, 48, 248, 120, 68
		flags, step, nregs = 0x100003, 1<<8, 16
	case "arm64":
		size, offFlags, offPC, offX, offPS = 912, 0, 264, 8, 4
		flags, step, nregs = 0x400003, 1<<21, 29
	default:
		return fmt.Errorf("GOARCH %s", runtime.GOARCH)
	}
	raw := make([]byte, size+16)
	off := (16 - uintptr(unsafe.Pointer(&raw[0]))%16) % 16
	buf := raw[off : off+size]
	ptr := uintptr(unsafe.Pointer(&buf[0]))
	u64 := func(o uintptr) *uint64 { return (*uint64)(unsafe.Pointer(&buf[o])) }
	u32 := func(o uintptr) *uint32 { return (*uint32)(unsafe.Pointer(&buf[o])) }
	get := func() error {
		clear(buf)
		*u32(offFlags) = flags
		if r, _, e := procGetThreadContext.Call(uintptr(h), ptr); r == 0 {
			return fmt.Errorf("GetThreadContext: %w", e)
		}
		return nil
	}
	// skip reports registers the round trip leaves alone: Rsp keeps the
	// stack the thread was created with.
	skip := func(i uint32) bool { return runtime.GOARCH == "amd64" && i == 4 }
	if err := get(); err != nil {
		return err
	}
	fmt.Fprintf(w, "ctx get %x\n", *u32(offFlags)&flags)
	for i := uint32(0); i < nregs; i++ {
		if !skip(i) {
			*u64(offX + 8*uintptr(i)) = 0x1111111111111111*uint64(i%15+1) + uint64(i)
		}
	}
	*u64(offPC) = uint64(start) + 4
	*u32(offPS) |= step
	*u32(offFlags) = flags
	if r, _, e := procSetThreadContext.Call(uintptr(h), ptr); r == 0 {
		return fmt.Errorf("SetThreadContext: %w", e)
	}
	if err := get(); err != nil {
		return err
	}
	for i := uint32(0); i < nregs; i++ {
		if !skip(i) {
			fmt.Fprintf(w, "ctx reg %d %x\n", i, *u64(offX + 8*uintptr(i)))
		}
	}
	fmt.Fprintf(w, "ctx pc %x step %t\n", *u64(offPC)-uint64(start), *u32(offPS)&step != 0)
	return nil
}

// systrapwinWorkingSet records the Valid bits of touched and untouched pages.
func systrapwinWorkingSet(w *bufio.Writer) error {
	const pages = 4
	a, err := windows.VirtualAlloc(0, pages*4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return err
	}
	defer windows.VirtualFree(a, 0, windows.MEM_RELEASE)
	mem := unsafe.Slice((*byte)(unsafe.Pointer(a)), pages*4096)
	mem[0] = 1
	mem[2*4096] = 1
	var infos [pages]windows.PSAPI_WORKING_SET_EX_INFORMATION
	for i := range infos {
		infos[i].VirtualAddress = windows.Pointer(unsafe.Pointer(a + uintptr(i)*4096))
	}
	if err := windows.QueryWorkingSetEx(windows.CurrentProcess(), uintptr(unsafe.Pointer(&infos[0])), uint32(unsafe.Sizeof(infos))); err != nil {
		return err
	}
	fmt.Fprint(w, "ws")
	for _, in := range infos {
		fmt.Fprintf(w, " %t", in.VirtualAttributes.Valid())
	}
	fmt.Fprintln(w)
	return nil
}
