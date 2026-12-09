// Package slimvmbench holds a copy of the slimvm shadow
// (oracle/golden_slimvm.go) for the benchmarks of bench_slimvm_test.go.
// gen.sh writes the *_gen.go files; this file boots a machine over the
// silent scripted host, as the "engine main" scenario of
// oracle/slimvmshadow/emit.go does, and exports the measured operations.
package slimvmbench

import (
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// p would print a scenario line; the benchmarks print nothing.
func p(string, ...any) {}

type benchFile struct {
	memmap.File
	mem []byte
}

func (f *benchFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

func (f *benchFile) MemoryType() hostarch.MemoryType { return hostarch.MemoryTypeWriteBack }

// Bench is a booted machine and an address space over the scripted host.
type Bench struct {
	k    *SlimVM
	as   platform.AddressSpace
	file *benchFile
	keep []byte
}

// NewBench boots a three-vCPU machine on an Intel CPU with PCIDs.
func NewBench() *Bench {
	cpuid.Initialize()
	pagetables.DisableLA57()
	ring0.VirtualAddressBits = 48
	ring0.PhysicalAddressBits = 0
	emHost.silent = true
	emHost.feats = cpuid.FeatureSet{Function: cpuid.Static{
		{Eax: 0}:          {Eax: 0xd, Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		{Eax: 1}:          {Eax: 0x906ea, Ebx: 0x800, Ecx: 1<<0 | 1<<9 | 1<<17 | 1<<19 | 1<<20 | 1<<23 | 1<<26, Edx: 0x178bfbff},
		{Eax: 7}:          {Ebx: 1<<0 | 1<<7 | 1<<20, Ecx: 1 << 2},
		{Eax: 0x80000000}: {Eax: 0x80000008},
		{Eax: 0x80000001}: {Ecx: 1, Edx: 1<<11 | 1<<20 | 1<<29},
		{Eax: 0x80000008}: {Eax: 0x3030},
	}}
	emHost.procs = 1
	n, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	k, err := New(platform.Options{DeviceFile: fd.New(n), ApplicationCores: 1})
	if err != nil {
		panic(err)
	}
	as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		panic(err)
	}
	buf := make([]byte, 0x11000)
	off := int((0x1000 - uintptr(unsafe.Pointer(&buf[0]))&0xfff) & 0xfff)
	emHost.tid = 7
	return &Bench{k: k, as: as, file: &benchFile{mem: buf[off : off+0x10000]}, keep: buf}
}

// GetPut acquires and releases the vCPU of the calling thread.
func (b *Bench) GetPut() {
	c := b.k.machine.Get()
	b.k.machine.Put(c)
}

// MapUnmap maps 64 KiB of the file and unmaps it again.
func (b *Bench) MapUnmap() {
	if err := b.as.MapFile(0x400000, b.file, memmap.FileRange{Start: 0, End: 0x10000}, hostarch.ReadWrite, false); err != nil {
		panic(err)
	}
	b.as.Unmap(0x400000, 0x10000)
}
