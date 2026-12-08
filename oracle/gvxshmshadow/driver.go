//go:build ignore

// This file is not part of the oracle build. oracle/golden_gvxshm.go copies
// it next to pkg/gvx/shm's import.go and one host's import_<goos>.go into a
// temporary module, so the Linux oracle runs the Linux, Darwin, and Windows
// backings. oracle/hostgolden's "gvxshm" step runs it on the real Darwin
// and Windows hosts. tests/Gvx.Tests/GvxShmGoldenTests.cs replays the lines.
//
// The driver draws every input from a fixed seed and prints it, so the C#
// replay never needs the random source. Host file descriptors and addresses
// never reach the output.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"

	gerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// gvxshmLinuxFD creates a memfd of size bytes, sealed against shrinking when
// seal is set. gvxshm_linux.go sets it for the Linux backing.
var gvxshmLinuxFD func(size int64, seal bool) (int, func())

// gvxshmBadFD is a descriptor number that no test process has open.
const gvxshmBadFD = 999999

type gvxshmBacking struct {
	fd    int
	close func()
}

func gvxshmNewBacking(goos, kind string, size int64) gvxshmBacking {
	switch kind {
	case "neg":
		return gvxshmBacking{-1, func() {}}
	case "badfd":
		return gvxshmBacking{gvxshmBadFD, func() {}}
	}
	switch goos {
	case "linux":
		fd, c := gvxshmLinuxFD(size, kind == "sealed")
		return gvxshmBacking{fd, c}
	case "darwin":
		dir, err := os.MkdirTemp("", "netbe_gvxshm_")
		if err != nil {
			panic(err)
		}
		f, err := os.CreateTemp(dir, "gvx-shm-*")
		if err != nil {
			panic(err)
		}
		if err := f.Truncate(size); err != nil {
			panic(err)
		}
		return gvxshmBacking{int(f.Fd()), func() { _ = f.Close(); _ = os.RemoveAll(dir) }}
	default:
		return gvxshmBacking{-1, func() {}}
	}
}

func gvxshmErr(err error) string {
	if err == nil {
		return "ok"
	}
	var kinds []string
	for _, k := range []struct {
		name string
		err  error
	}{
		{"InvalidRange", ErrInvalidRange},
		{"Misaligned", ErrMisaligned},
		{"QuotaExceeded", ErrQuotaExceeded},
		{"UnsealedMemory", ErrUnsealedMemory},
		{"UnsupportedBackend", ErrUnsupportedBackend},
		{"ImporterClosed", ErrImporterClosed},
	} {
		if errors.Is(err, k.err) {
			kinds = append(kinds, k.name)
		}
	}
	if len(kinds) == 0 {
		kinds = append(kinds, "Other")
	}
	return fmt.Sprintf("err %s %q", strings.Join(kinds, ","), err.Error())
}

// gvxshmErrno prints an error of a memmap method: an errno, or a bus error
// that wraps one.
func gvxshmErrno(err error) string {
	if err == nil {
		return "ok"
	}
	var be *memmap.BusError
	if errors.As(err, &be) {
		return fmt.Sprintf("bus %d", gvxshmErrnoNum(be.Err))
	}
	return fmt.Sprintf("errno %d", gvxshmErrnoNum(err))
}

func gvxshmErrnoNum(err error) int {
	var e *gerrors.Error
	if errors.As(err, &e) {
		return int(linuxerr.ToUnix(e))
	}
	panic(fmt.Sprintf("not an errno: %v", err))
}

func gvxshmAccess(a hostarch.AccessType) string {
	b := []byte("---")
	if a.Read {
		b[0] = 'r'
	}
	if a.Write {
		b[1] = 'w'
	}
	if a.Execute {
		b[2] = 'x'
	}
	return string(b)
}

func gvxshmPick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	goos := runtime.GOOS
	if len(os.Args) > 2 {
		goos = os.Args[2]
	}
	gvxshmRun(w, goos)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func gvxshmRun(w *bufio.Writer, goos string) {
	r := rand.New(rand.NewPCG(7, 11))
	page := uint64(hostarch.PageSize)
	fmt.Fprintf(w, "goos %s page %d\n", goos, page)

	var backings []gvxshmBacking
	defer func() {
		for _, b := range backings {
			b.close()
		}
	}()
	type region struct {
		r  *ImportedRegion
		id int
	}
	var imp *Importer
	var regions []region
	kinds := []string{"sealed", "sealed", "sealed", "sealed", "sealed", "sealed", "unsealed", "neg", "badfd"}
	accesses := []hostarch.AccessType{
		hostarch.Read, hostarch.Write, hostarch.ReadWrite, hostarch.Execute, hostarch.AnyAccess, hostarch.NoAccess,
	}

	newImporter := func() {
		// A wider alignment than the host page makes ImportWholeFD's base
		// check depend on where mmap puts the view, and the error prints the
		// address. Only a real Darwin host, whose views are 16 KiB aligned,
		// draws it.
		aligns := []uint64{0, 0, page}
		if goos == "darwin" && runtime.GOOS == "darwin" {
			aligns = append(aligns, 4*page)
		}
		opts := Options{
			PlatformName:     gvxshmPick(r, []string{"", "", "", "systrap", "kvm", "hvf", "hvf", "whpx"}),
			HostMappingAlign: gvxshmPick(r, aligns),
			QuotaBytes:       gvxshmPick(r, []uint64{0, 0, 8 * page, 32 * page}),
		}
		imp = NewImporter(opts)
		regions = nil
		fmt.Fprintf(w, "new platform=%q align=%d quota=%d -> align=%d quota=%d\n", opts.PlatformName, opts.HostMappingAlign, opts.QuotaBytes, imp.Alignment(), imp.QuotaBytes())
	}
	newImporter()

	for op := 0; op < 1500; op++ {
		switch c := r.IntN(40); {
		case c == 0:
			newImporter()
		case c < 11:
			kind := gvxshmPick(r, kinds)
			bsize := int64(gvxshmPick(r, []uint64{0, page, 2 * page, 4 * page, 8 * page, 16 * page, 16 * page, 16 * page, page + 100}))
			offset := gvxshmPick(r, []uint64{0, 0, 0, 0, page, 2 * page, 4 * page, 100})
			size := gvxshmPick(r, []uint64{0, page, page, 2 * page, 4 * page, 8 * page, 100, ^uint64(0) - page + 1})
			writable := r.IntN(2) == 0
			b := gvxshmNewBacking(goos, kind, bsize)
			backings = append(backings, b)
			reg, err := imp.ImportFD(b.fd, offset, size, writable)
			fmt.Fprintf(w, "import %d kind=%s bsize=%d offset=%d size=%d writable=%t -> %s", op, kind, bsize, offset, size, writable, gvxshmErr(err))
			if err == nil {
				regions = append(regions, region{reg, op})
				fmt.Fprintf(w, " region size=%d host=%d bytes=%d", reg.Size(), reg.HostSize(), len(reg.Bytes()))
			}
			fmt.Fprintf(w, " used=%d\n", imp.UsedBytes())
		case c < 17:
			kind := gvxshmPick(r, kinds)
			bsize := int64(gvxshmPick(r, []uint64{0, page, 2 * page, 4 * page, 8 * page, 16 * page, 16 * page, 16 * page, page + 100}))
			guest := gvxshmPick(r, []uint64{0, page, 2 * page, 4 * page, 16 * page, 100})
			maxHost := gvxshmPick(r, []uint64{0, 0, 2 * page, 8 * page})
			writable := r.IntN(2) == 0
			b := gvxshmNewBacking(goos, kind, bsize)
			backings = append(backings, b)
			reg, err := imp.ImportWholeFD(b.fd, guest, maxHost, writable)
			fmt.Fprintf(w, "whole %d kind=%s bsize=%d guest=%d max=%d writable=%t -> %s", op, kind, bsize, guest, maxHost, writable, gvxshmErr(err))
			if err == nil {
				regions = append(regions, region{reg, op})
				fmt.Fprintf(w, " region size=%d host=%d bytes=%d", reg.Size(), reg.HostSize(), len(reg.Bytes()))
			}
			fmt.Fprintf(w, " used=%d\n", imp.UsedBytes())
		case c == 17 && r.IntN(3) == 0:
			imp.ReleaseAll()
			fmt.Fprintf(w, "releaseall used=%d has=%t\n", imp.UsedBytes(), imp.HasImported())
		case c < 20 && c != 17:
			ram := gvxshmPick(r, []uint64{0, 3, page * 4, 1 << 30, 8 << 30, 64 << 30})
			fmt.Fprintf(w, "defaultquota %d -> %d\n", ram, DefaultQuotaBytes(ram))
		default:
			if len(regions) == 0 {
				fmt.Fprintf(w, "noregion used=%d has=%t\n", imp.UsedBytes(), imp.HasImported())
				continue
			}
			rg := regions[r.IntN(len(regions))]
			reg := rg.r
			pages := gvxshmPick(r, []uint64{0, 1, 1, 1, 2, 4, 16})
			start := gvxshmPick(r, []uint64{0, 0, 1, 2}) * page
			fr := memmap.FileRange{Start: start, End: start + pages*page}
			switch sub := r.IntN(11); sub {
			case 0:
				reg.IncRef(fr, 0)
				fmt.Fprintf(w, "incref %d [%d,%d)\n", rg.id, fr.Start, fr.End)
			case 1:
				reg.DecRef(fr)
				fmt.Fprintf(w, "decref %d [%d,%d) unmapped=%t used=%d\n", rg.id, fr.Start, fr.End, reg.Unmapped(), imp.UsedBytes())
			case 2:
				at := gvxshmPick(r, []hostarch.AccessType{hostarch.Read, hostarch.Write, hostarch.Write, hostarch.ReadWrite, hostarch.ReadWrite, hostarch.Execute, hostarch.AnyAccess})
				if r.IntN(8) == 0 {
					fr.End = fr.Start - page
				}
				bs, err := reg.MapInternal(fr, at)
				fmt.Fprintf(w, "mapinternal %d [%d,%d) %s -> %s", rg.id, fr.Start, fr.End, gvxshmAccess(at), gvxshmErrno(err))
				if err == nil {
					fmt.Fprintf(w, " n=%d", bs.NumBytes())
					if at.Write {
						v := byte(op)
						bs.Head().ToSlice()[0] = v
						fmt.Fprintf(w, " wrote=%d read=%d", v, reg.Bytes()[fr.Start])
					}
				}
				fmt.Fprintln(w)
			case 3:
				fd, err := reg.DataFD(fr)
				fmt.Fprintf(w, "datafd %d [%d,%d) -> %s valid=%t\n", rg.id, fr.Start, fr.End, gvxshmErrno(err), fd >= 0)
			case 4:
				fmt.Fprintf(w, "fd %d valid=%t\n", rg.id, reg.FD() >= 0)
			case 5:
				opts := memmap.MMapOpts{
					Perms:    gvxshmPick(r, accesses),
					MaxPerms: hostarch.AnyAccess,
					Private:  r.IntN(2) == 0,
				}
				fmt.Fprintf(w, "configure %d perms=%s private=%t", rg.id, gvxshmAccess(opts.Perms), opts.Private)
				err := reg.ConfigureMMap(&opts)
				fmt.Fprintf(w, " -> %s max=%s\n", gvxshmErrno(err), gvxshmAccess(opts.MaxPerms))
			case 6, 7:
				ar := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(pages*page)}
				writable := r.IntN(2) == 0
				var err error
				name := "addmapping"
				if sub == 7 {
					name = "copymapping"
					err = reg.CopyMapping(nil, nil, ar, ar, start, writable)
				} else {
					err = reg.AddMapping(nil, nil, ar, start, writable)
				}
				fmt.Fprintf(w, "%s %d len=%d off=%d writable=%t -> %s\n", name, rg.id, pages*page, start, writable, gvxshmErrno(err))
			case 8:
				reg.RemoveMapping(nil, nil, hostarch.AddrRange{}, 0, false)
				fmt.Fprintf(w, "removemapping %d unmapped=%t used=%d\n", rg.id, reg.Unmapped(), imp.UsedBytes())
			case 9:
				at := gvxshmPick(r, accesses)
				req := memmap.MappableRange{Start: start, End: start + page}
				opt := memmap.MappableRange{Start: 0, End: gvxshmPick(r, []uint64{1, 2, 4, 32}) * page}
				ts, err := reg.Translate(nil, req, opt, at)
				fmt.Fprintf(w, "translate %d req=[%d,%d) opt=[%d,%d) %s -> %s", rg.id, req.Start, req.End, opt.Start, opt.End, gvxshmAccess(at), gvxshmErrno(err))
				for _, t := range ts {
					fmt.Fprintf(w, " [%d,%d)@%d %s self=%t", t.Source.Start, t.Source.End, t.Offset, gvxshmAccess(t.Perms), t.File == memmap.File(reg))
				}
				fmt.Fprintln(w)
			case 10:
				if r.IntN(4) == 0 {
					reg.Release()
					fmt.Fprintf(w, "release %d unmapped=%t used=%d\n", rg.id, reg.Unmapped(), imp.UsedBytes())
				} else {
					fmt.Fprintf(w, "info %d size=%d host=%d writable=%t unmapped=%t bytes=%d huge=%t inval=%s\n", rg.id, reg.Size(), reg.HostSize(), reg.Writable(), reg.Unmapped(), len(reg.Bytes()), reg.MayUseHugepages(), gvxshmErrno(reg.InvalidateUnsavable(nil)))
				}
			}
		}
	}
	fmt.Fprintf(w, "end used=%d has=%t\n", imp.UsedBytes(), imp.HasImported())
}
