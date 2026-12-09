// Package kvmbench holds a copy of the kvm shadow (oracle/golden_kvm.go)
// for the benchmarks of bench_kvm_test.go. gen.sh writes the *_gen.go
// files; this file boots a machine over the silent scripted host, as the
// "engine full" scenario of oracle/kvmshadow/emit.go does, and exports the
// measured operations.
package kvmbench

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

const benchMaps = "8000000000-8000010000 r-xp 00000000 08:01 100 /fake/sentry\n" +
	"7e0000000000-7e0000002000 ---s 00000000 00:01 7 /dev/zero (deleted)\n"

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
	k    *KVM
	as   platform.AddressSpace
	file *benchFile
	keep []byte
}

// NewBench boots a three-vCPU machine that maps the whole address space.
func NewBench() *Bench {
	cpuid.Initialize()
	pagetables.DisableLA57()
	forceMappingEntireAddressSpace = true
	ring0.VirtualAddressBits = 48
	ring0.PhysicalAddressBits = 0
	e := func(fn, idx, eax, ebx, ecx, edx uint32) cpuidEntry {
		return cpuidEntry{function: fn, index: idx, eax: eax, ebx: ebx, ecx: ecx, edx: edx}
	}
	t := []cpuidEntry{
		e(0, 0, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
		e(1, 0, 0x906ea, 0x800, 1<<0|1<<9|1<<17|1<<19|1<<20|1<<23|1<<26, 0x178bfbff),
		e(7, 0, 0, 1<<0|1<<7|1<<20, 1<<2, 0),
		e(0x80000000, 0, 0x80000008, 0, 0, 0),
		e(0x80000001, 0, 0, 0, 1, 1<<11|1<<20|1<<29),
		e(0x80000008, 0, 0x3030, 0, 0, 0),
	}
	emHost.silent = true
	emHost.cpuid = t
	emHost.feats = cpuid.FeatureSet{Function: &cpuidEntries{}}
	emHost.maps = benchMaps
	emHost.mmaps = []uintptr{0x7e0000000000}
	emHost.procs = 1
	emHost.tscKhz = 2000000
	emHost.ext = map[uintptr]uintptr{_KVM_CAP_MAX_VCPUS: 255, _KVM_CAP_MAX_MEMSLOTS: 32764, _KVM_CAP_TSC_CONTROL: 1}
	n, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	k, err := New(fd.New(n), Config{ApplicationCores: 1})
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
