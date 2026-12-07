package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/gasket"
	"z.gfire.dev/gvx/pkg/abi/ib"
	"z.gfire.dev/gvx/pkg/abi/nvgpu"
	"z.gfire.dev/gvx/pkg/abi/tpu"
	"z.gfire.dev/gvx/pkg/marshal"
)

func init() { registerGolden("abiext", goldenABIExt) }

// goldenABIExt records the hand-written and generated helpers of pkg/abi/{gasket,
// ib, tpu, nvgpu}. One vector per line; a string result is always last.
func goldenABIExt(dir string) error {
	r := rand.New(rand.NewPCG(21, 22))
	randBytes := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	// load fills m from random bytes and returns m's marshalled form. go_marshal
	// skips blank (_) fields, so their bytes come back zero. C# copies them
	// (see docs/port/divergences.md), so vectors start from normalized bytes.
	load := func(m marshal.Marshallable) []byte {
		m.UnmarshalBytes(randBytes(m.SizeBytes()))
		b := make([]byte, m.SizeBytes())
		m.MarshalBytes(b)
		return b
	}
	marshalHex := func(m marshal.Marshallable) string {
		b := make([]byte, m.SizeBytes())
		m.MarshalBytes(b)
		return hex.EncodeToString(b)
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		// Hand-ported functions and methods that the C# port must define.
		for _, m := range abiMethods {
			recv := m[1]
			if recv == "" {
				recv = "-"
			}
			fmt.Fprintf(w, "mt %s %s %s\n", m[0], recv, m[2])
		}

		// gasket: ioctl numbers and Ioctl.String.
		ioctls := []struct {
			name string
			v    gasket.Ioctl
		}{
			{"GASKET_IOCTL_RESET", gasket.GASKET_IOCTL_RESET}, {"GASKET_IOCTL_SET_EVENTFD", gasket.GASKET_IOCTL_SET_EVENTFD},
			{"GASKET_IOCTL_CLEAR_EVENTFD", gasket.GASKET_IOCTL_CLEAR_EVENTFD}, {"GASKET_IOCTL_NUMBER_PAGE_TABLES", gasket.GASKET_IOCTL_NUMBER_PAGE_TABLES},
			{"GASKET_IOCTL_PAGE_TABLE_SIZE", gasket.GASKET_IOCTL_PAGE_TABLE_SIZE}, {"GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE", gasket.GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE},
			{"GASKET_IOCTL_PARTITION_PAGE_TABLE", gasket.GASKET_IOCTL_PARTITION_PAGE_TABLE}, {"GASKET_IOCTL_MAP_BUFFER", gasket.GASKET_IOCTL_MAP_BUFFER},
			{"GASKET_IOCTL_UNMAP_BUFFER", gasket.GASKET_IOCTL_UNMAP_BUFFER}, {"GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS", gasket.GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS},
			{"GASKET_IOCTL_REGISTER_INTERRUPT", gasket.GASKET_IOCTL_REGISTER_INTERRUPT}, {"GASKET_IOCTL_UNREGISTER_INTERRUPT", gasket.GASKET_IOCTL_UNREGISTER_INTERRUPT},
			{"GASKET_IOCTL_MAP_DMA_BUF", gasket.GASKET_IOCTL_MAP_DMA_BUF},
		}
		for _, io := range ioctls {
			fmt.Fprintf(w, "gi %s %d %s\n", io.name, uint32(io.v), io.v)
		}
		for _, v := range []uint32{0, 1, 0xdc, 0x4008dc00, ^uint32(0), r.Uint32(), r.Uint32()} {
			fmt.Fprintf(w, "gs %d %s\n", v, gasket.Ioctl(v))
		}
		vars := []struct {
			name string
			v    uint32
		}{
			{"Gasket.GASKET_IOCTL_BASE", gasket.GASKET_IOCTL_BASE},
			{"Gasket.SizeofGasketInterruptEventFd", gasket.SizeofGasketInterruptEventFd},
			{"Gasket.SizeofGasketPageTableIoctl", gasket.SizeofGasketPageTableIoctl},
			{"Gasket.SizeofGasketInterruptMapping", gasket.SizeofGasketInterruptMapping},
			{"Gasket.SizeofGasketPageTableDmaBufIoctl", gasket.SizeofGasketPageTableDmaBufIoctl},
			{"Gasket.SizeOfUnsignedLong", gasket.SizeOfUnsignedLong},
			{"Ib.RDMAVerbsIoctl", ib.RDMAVerbsIoctl},
			{"Ib.SizeofUverbsIoctlHdr", ib.SizeofUverbsIoctlHdr},
			{"Ib.SizeofUverbsAttr", ib.SizeofUverbsAttr},
			{"Nvgpu.CtrlXxxInfoSize", nvgpu.CtrlXxxInfoSize},
			{"Nvgpu.CtrlGpuRegOpSize", nvgpu.CtrlGpuRegOpSize},
			{"Nvgpu.SizeofIoctlRegisterFD", nvgpu.SizeofIoctlRegisterFD},
			{"Nvgpu.SizeofIoctlAllocOSEvent", nvgpu.SizeofIoctlAllocOSEvent},
			{"Nvgpu.SizeofIoctlFreeOSEvent", nvgpu.SizeofIoctlFreeOSEvent},
			{"Nvgpu.SizeofRMAPIVersion", nvgpu.SizeofRMAPIVersion},
			{"Nvgpu.SizeofIoctlSysParams", nvgpu.SizeofIoctlSysParams},
			{"Nvgpu.SizeofIoctlWaitOpenComplete", nvgpu.SizeofIoctlWaitOpenComplete},
			{"Nvgpu.SizeofIoctlNVOS02ParametersWithFD", nvgpu.SizeofIoctlNVOS02ParametersWithFD},
			{"Nvgpu.SizeofNVOS00Parameters", nvgpu.SizeofNVOS00Parameters},
			{"Nvgpu.SizeofNVOS21Parameters", nvgpu.SizeofNVOS21Parameters},
			{"Nvgpu.SizeofIoctlNVOS33ParametersWithFD", nvgpu.SizeofIoctlNVOS33ParametersWithFD},
			{"Nvgpu.SizeofNVOS30Parameters", nvgpu.SizeofNVOS30Parameters},
			{"Nvgpu.SizeofNVOS32Parameters", nvgpu.SizeofNVOS32Parameters},
			{"Nvgpu.SizeofNVOS34Parameters", nvgpu.SizeofNVOS34Parameters},
			{"Nvgpu.SizeofNVOS39Parameters", nvgpu.SizeofNVOS39Parameters},
			{"Nvgpu.SizeofNVOS41Parameters", nvgpu.SizeofNVOS41Parameters},
			{"Nvgpu.SizeofNVOS54Parameters", nvgpu.SizeofNVOS54Parameters},
			{"Nvgpu.SizeofNVOS55Parameters", nvgpu.SizeofNVOS55Parameters},
			{"Nvgpu.SizeofNVOS56Parameters", nvgpu.SizeofNVOS56Parameters},
			{"Nvgpu.SizeofNVOS57Parameters", nvgpu.SizeofNVOS57Parameters},
			{"Nvgpu.SizeofNVOS64Parameters", nvgpu.SizeofNVOS64Parameters},
		}
		for _, v := range vars {
			fmt.Fprintf(w, "var %s %d\n", v.name, v.v)
		}

		// tpu: interrupt maps, as sorted offsets per BAR, and lookups.
		maps := []struct {
			name string
			m    map[uint64]map[uint64]struct{}
		}{{"TPUV4InterruptsMap", tpu.TPUV4InterruptsMap}, {"TPUV4liteInterruptsMap", tpu.TPUV4liteInterruptsMap}}
		for _, m := range maps {
			var bars []uint64
			for bar := range m.m {
				bars = append(bars, bar)
			}
			slices.Sort(bars)
			for _, bar := range bars {
				var offs []uint64
				for off := range m.m[bar] {
					offs = append(offs, off)
				}
				slices.Sort(offs)
				fmt.Fprintf(w, "tm %s %d %d", m.name, bar, len(offs))
				for _, off := range offs {
					fmt.Fprintf(w, " %d", off)
				}
				fmt.Fprintln(w)
			}
			for _, bar := range []uint64{0, 1, 2, 3} {
				for _, off := range []uint64{0, 0x15b0008, 0x19b0020, 0x4720018, 0x4720010} {
					_, ok := m.m[bar][off]
					fmt.Fprintf(w, "tl %s %d %d %t\n", m.name, bar, off, ok)
				}
			}
		}

		// nvgpu: ClassID and Handle formatting.
		ids := []uint32{0, 1, 2, 0x41, 0x42, 0x80, 0x2080, 0xc86f, ^uint32(0)}
		for i := 0; i < 10; i++ {
			ids = append(ids, r.Uint32(), r.Uint32()&0xffff)
		}
		for _, id := range ids {
			c := nvgpu.ClassID(id)
			fmt.Fprintf(w, "ci %d %t %s\n", id, c.IsRootClient(), c)
			fmt.Fprintf(w, "hd %d %s\n", id, nvgpu.Handle{Val: id})
		}
		for _, b := range []bool{false, true} {
			p := nvgpu.GetRmAllocParamObj(b)
			fmt.Fprintf(w, "ro %t %d\n", b, p.SizeBytes())
		}

		// Interface methods (generated accessors and hand-written ones) on
		// every registered struct: unmarshal random bytes, call the getters,
		// call the setters, and record the marshalled result.
		for _, s := range abiStructs {
			m := s.new()
			if hs, ok := m.(nvgpu.HasStatus); ok {
				in := load(m)
				v := r.Uint32()
				got := hs.GetStatus()
				hs.SetStatus(v)
				fmt.Fprintf(w, "hs %s %s %x %d %d %s\n", s.ns, s.name, in, got, v, marshalHex(m))
			}
			m = s.new()
			if hf, ok := m.(nvgpu.HasFrontendFD); ok {
				in := load(m)
				v := int32(r.Uint32())
				got := hf.GetFrontendFD()
				hf.SetFrontendFD(v)
				fmt.Fprintf(w, "hf %s %s %x %d %d %s\n", s.ns, s.name, in, got, v, marshalHex(m))
			}
			m = s.new()
			if hp, ok := m.(nvgpu.HasPOsEvent); ok {
				in := load(m)
				v := nvgpu.P64(r.Uint64())
				got := hp.GetPOsEvent()
				hp.SetPOsEvent(v)
				fmt.Fprintf(w, "hp %s %s %x %d %d %s\n", s.ns, s.name, in, got, v, marshalHex(m))
			}
			m = s.new()
			if hc, ok := m.(nvgpu.HasCtrlInfoList); ok {
				in := load(m)
				v := nvgpu.P64(r.Uint64())
				size, list := hc.ListSize(), hc.CtrlInfoList()
				hc.SetCtrlInfoList(v)
				fmt.Fprintf(w, "hc %s %s %x %d %d %d %s\n", s.ns, s.name, in, size, list, v, marshalHex(m))
			}
			m = s.new()
			if ra, ok := m.(nvgpu.RmAllocParamType); ok {
				in := load(m)
				a, b := nvgpu.P64(r.Uint64()), nvgpu.P64(r.Uint64())
				cls, alloc, rights := ra.GetHClass(), ra.GetPAllocParms(), ra.GetPRightsRequested()
				os64 := ra.ToOS64()
				ra.SetPAllocParms(a)
				setRights := "ok"
				func() {
					defer func() {
						if recover() != nil {
							setRights = "panic"
						}
					}()
					ra.SetPRightsRequested(b)
				}()
				after := marshalHex(m)
				var other nvgpu.NVOS64_PARAMETERS
				load(&other)
				ra.FromOS64(other)
				fmt.Fprintf(w, "ra %s %s %x %d %d %d %s %d %d %s %s %s %s\n", s.ns, s.name, in, cls, alloc, rights, marshalHex(&os64), a, b, after, marshalHex(&other), marshalHex(m), setRights)
			}
		}
	})
}
