package main

// Golden data for pkg/sentry/blockdev. stats.txt replays random requests on
// Stats with a manual clock, firsttouch.txt replays FirstTouch claims, and
// registry.txt replays Registry operations. Every line prints its inputs, so
// tests/Gvx.Tests/BlockdevGoldenTests.cs needs no random source.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/blockdev"
)

func init() { registerGolden("blockdev", goldenBlockdev) }

type blockdevClock struct{ now int64 }

func (c *blockdevClock) read() int64 { return c.now }

func blockdevSnap(s blockdev.Snapshot) string {
	f := s.Fields()
	parts := make([]string, len(f))
	for i, v := range f {
		parts[i] = fmt.Sprint(v)
	}
	return strings.Join(parts, " ")
}

func goldenBlockdev(dir string) error {
	if err := blockdevStats(dir); err != nil {
		return err
	}
	if err := blockdevFirstTouch(dir); err != nil {
		return err
	}
	return blockdevRegistry(dir)
}

func blockdevStats(dir string) error {
	r := rand.New(rand.NewPCG(1101, 1102))
	sizes := []int64{-5, 0, 1, 511, 512, 513, 4096, 65536, 1 << 20}
	return createText(filepath.Join(dir, "stats.txt"), func(w *bufio.Writer) {
		for script := 0; script < 40; script++ {
			clk := &blockdevClock{now: r.Int64N(1 << 40)}
			s := blockdev.NewStats(clk.read)
			fmt.Fprintf(w, "new %d\n", clk.now)
			var slots [4]*blockdev.Request
			for step := 0; step < 120; step++ {
				switch op := r.IntN(20); {
				case op < 5:
					var d int64
					switch r.IntN(6) {
					case 0:
						d = 0
					case 1:
						d = int64(time.Hour)
					case 2:
						d = r.Int64N(int64(time.Millisecond))
					default:
						d = r.Int64N(int64(30 * time.Millisecond))
					}
					clk.now += d
					fmt.Fprintf(w, "adv %d\n", d)
				case op < 9:
					i := r.IntN(len(slots))
					if slots[i] != nil {
						fmt.Fprintf(w, "skip\n")
						continue
					}
					req := s.Begin()
					slots[i] = &req
					fmt.Fprintf(w, "begin %d\n", i)
				case op < 13:
					i := r.IntN(len(slots))
					if slots[i] == nil {
						fmt.Fprintf(w, "skip\n")
						continue
					}
					kind := blockdev.Op(r.IntN(4))
					n := sizes[r.IntN(len(sizes))]
					if r.IntN(3) == 0 {
						n = r.Int64N(1 << 22)
					}
					s.End(kind, *slots[i], n)
					slots[i] = nil
					fmt.Fprintf(w, "end %d %d %d\n", i, kind, n)
				case op < 15:
					kind := blockdev.Op(r.IntN(4))
					n := sizes[r.IntN(len(sizes))]
					s.Add(kind, n)
					fmt.Fprintf(w, "add %d %d\n", kind, n)
				case op < 16:
					s.SetClock(clk.read)
					fmt.Fprintf(w, "setclock\n")
				default:
					fmt.Fprintf(w, "snap => %s\n", blockdevSnap(s.Snapshot()))
				}
			}
		}
	})
}

func blockdevFirstTouch(dir string) error {
	r := rand.New(rand.NewPCG(1103, 1104))
	return createText(filepath.Join(dir, "firsttouch.txt"), func(w *bufio.Writer) {
		for script := 0; script < 60; script++ {
			var size uint64
			switch r.IntN(4) {
			case 0:
				size = uint64(r.IntN(3 * blockdev.PageSize))
			case 1:
				size = uint64(r.IntN(200)) * blockdev.PageSize
			default:
				size = uint64(r.Int64N(1 << 24))
			}
			ft := blockdev.NewFirstTouch(size)
			fmt.Fprintf(w, "new %d\n", size)
			for step := 0; step < 40; step++ {
				var off, n uint64
				switch r.IntN(5) {
				case 0:
					off, n = 0, size+uint64(r.IntN(10000))
				case 1:
					off, n = size+uint64(r.IntN(100)), uint64(r.IntN(10000))
				case 2:
					off, n = uint64(r.Int64N(int64(size)+1)), 0
				default:
					off = uint64(r.Int64N(int64(size) + 1))
					n = uint64(r.Int64N(1 << 20))
				}
				fmt.Fprintf(w, "claim %d %d => %d\n", off, n, ft.Claim(off, n))
			}
		}
	})
}

// blockdevHandlerID is the sectors handler that registry.txt registers. It
// reports 1000 sectors for each step of the minor number.
const blockdevHandlerID = blockdev.SectorsHandlerID(7)

func blockdevDevice(d *blockdev.Device) string {
	if d == nil {
		return "nil"
	}
	return fmt.Sprintf("%s %d:%d ro=%t sectors=%d", d.Name, d.Major, d.Minor, d.ReadOnly, d.Sectors())
}

func blockdevRegistry(dir string) error {
	blockdev.RegisterSectorsHandler(blockdevHandlerID, func(d *blockdev.Device) uint64 { return uint64(d.Minor) * 1000 })
	r := rand.New(rand.NewPCG(1105, 1106))
	return createText(filepath.Join(dir, "registry.txt"), func(w *bufio.Writer) {
		// Names over the first two letter widths.
		{
			reg := &blockdev.Registry{}
			for i := 0; i < 720; i++ {
				d, err := reg.Add(blockdev.Options{})
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "name %d %s %d\n", i, d.Name, d.Minor)
			}
		}
		for script := 0; script < 30; script++ {
			reg := &blockdev.Registry{}
			fmt.Fprintln(w, "new")
			var live []*blockdev.Device
			for step := 0; step < 60; step++ {
				switch op := r.IntN(10); {
				case op < 4:
					opts := blockdev.Options{ReadOnly: r.IntN(2) == 0}
					var desc string
					switch r.IntN(4) {
					case 0:
						opts.SectorsCount = uint64(r.Int64N(1 << 30))
						desc = fmt.Sprintf("count %d", opts.SectorsCount)
					case 1:
						opts.SectorsHandler = blockdevHandlerID
						desc = "handler"
					case 2:
						v := uint64(r.Int64N(1 << 30))
						opts.Sectors = func() uint64 { return v }
						desc = fmt.Sprintf("func %d", v)
					default:
						desc = "none"
					}
					d, err := reg.Add(opts)
					if err != nil {
						panic(err)
					}
					live = append(live, d)
					fmt.Fprintf(w, "add %t %s => %s\n", opts.ReadOnly, desc, blockdevDevice(d))
				case op < 6:
					if len(live) == 0 {
						fmt.Fprintln(w, "skip")
						continue
					}
					i := r.IntN(len(live))
					d := live[i]
					reg.Remove(d)
					drop := r.IntN(3) != 0
					fmt.Fprintf(w, "remove %d %s %t\n", i, d.Name, drop)
					if drop {
						live = append(live[:i], live[i+1:]...)
					}
				case op < 8:
					name := fmt.Sprintf("vd%c", 'a'+r.IntN(8))
					fmt.Fprintf(w, "find %s => %s\n", name, blockdevDevice(reg.Find(name)))
				case op < 9:
					if len(live) == 0 {
						fmt.Fprintln(w, "skip")
						continue
					}
					i := r.IntN(len(live))
					d := live[i]
					sectors := uint64(r.Int64N(1 << 20))
					h := blockdev.SectorsStatic
					if r.IntN(3) == 0 {
						h = blockdevHandlerID
					}
					d.SetSectors(sectors, h)
					fmt.Fprintf(w, "setsectors %d %s %d %d => %d\n", i, d.Name, sectors, h, d.Sectors())
				default:
					var parts []string
					for _, d := range reg.Devices() {
						parts = append(parts, blockdevDevice(d))
					}
					fmt.Fprintf(w, "devices => [%s]\n", strings.Join(parts, ", "))
				}
			}
		}
	})
}
