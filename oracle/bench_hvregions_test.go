package main

// Go side of the hvcommon RegionMap comparison. The C# twins live in
// bench/Gvx.Benchmarks/RegionMapBench.cs under the same names. Each op runs
// 1024 times per iteration against a backend that accepts every call.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

const hvrBenchOps = 1024

type hvrBenchBackend struct{}

func (hvrBenchBackend) MapHost(uintptr, uint64, uintptr, bool) error { return nil }
func (hvrBenchBackend) UnmapGPA(uint64, uintptr) error               { return nil }
func (hvrBenchBackend) RefusedMemory(error) bool                     { return false }
func (hvrBenchBackend) AllocCopy(uintptr) ([]byte, error)            { return nil, nil }
func (hvrBenchBackend) FreeCopy([]byte) error                        { return nil }

type hvrBenchFile struct {
	memmap.File
	id int
}

func hvrBenchMap() *hvcommon.RegionMap {
	return hvcommon.NewRegionMap(hvrBenchBackend{}, hvcommon.RegionMapConfig{
		Granule:          hvcommon.PageSize4K,
		Base:             0x1_4000_0000,
		Limit:            0x1_4000_0000 + 1<<30,
		SeparateReadOnly: true,
	})
}

func BenchmarkRegionMap(b *testing.B) {
	// Lookup resolves 4K blocks inside 256 mapped 64K regions.
	b.Run("Lookup", func(b *testing.B) {
		m := hvrBenchMap()
		f := &hvrBenchFile{id: 1}
		var u hvcommon.RegionUser
		blocks := make([][]hvcommon.HostBlock, 256)
		for i := range blocks {
			host := uintptr(0x7f00_0000_0000) + uintptr(i)*0x20000
			if _, err := m.ResolveBlocks(&u, f, []hvcommon.HostBlock{{Addr: host, Len: 0x10000}}, false); err != nil {
				b.Fatal(err)
			}
			blocks[i] = []hvcommon.HostBlock{{Addr: host + uintptr(i%16)*0x1000, Len: 0x1000}}
		}
		var acc uint64
		for b.Loop() {
			for i := 0; i < hvrBenchOps; i++ {
				runs, _ := m.ResolveBlocks(&u, f, blocks[(i*97)%256], false)
				acc += runs[0].GPA
			}
		}
		sink += acc
	})
	// PinChurn maps a fresh 4K region at a GVA, then clears it, which unmaps
	// the region and returns its GPA to the free list.
	b.Run("PinChurn", func(b *testing.B) {
		m := hvrBenchMap()
		f := &hvrBenchFile{id: 2}
		var u hvcommon.RegionUser
		blocks := make([][]hvcommon.HostBlock, 64)
		for i := range blocks {
			blocks[i] = []hvcommon.HostBlock{{Addr: uintptr(0x7f00_0000_0000) + uintptr(i)*0x3000, Len: 0x1000}}
		}
		var acc uint64
		for b.Loop() {
			for i := 0; i < hvrBenchOps; i++ {
				gva := uint64(0x400000) + uint64(i%64)*0x1000
				runs, err := m.ResolvePinnedBlocks(&u, f, blocks[i%64], i%3 == 0)
				if err != nil {
					b.Fatal(err)
				}
				acq, drop := u.RecordRuns(gva, runs)
				m.FinishPin(runs, acq, drop)
				acc += runs[0].GPA
				m.ReleaseRegions(u.ClearRange(gva, gva+0x1000))
			}
		}
		sink += acc
	})
}
