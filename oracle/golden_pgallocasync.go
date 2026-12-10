package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"

	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { registerGolden("pgallocasync", goldenPgallocAsync) }

// pgaFailReader wraps an AsyncReader. With mode "short", every completion
// reports zero bytes and EIO; with mode "wait", Wait fails with EIO. Wait
// blocks until gate is closed, so no load fails before every LoadFrom
// returns.
type pgaFailReader struct {
	stateio.AsyncReader
	mode string
	gate chan struct{}
}

func (r *pgaFailReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	<-r.gate
	if r.mode == "wait" {
		return cs, linuxerr.EIO
	}
	n := len(cs)
	cs, err := r.AsyncReader.Wait(cs, minCompletions)
	for i := n; i < len(cs); i++ {
		cs[i].N = 0
		cs[i].Err = linuxerr.EIO
	}
	return cs, err
}

// pgaPattern fills b, which holds the bytes at file offset off, with the
// pattern of seed.
func pgaPattern(b []byte, off uint64, seed uint64) {
	for i := range b {
		o := off + uint64(i)
		b[i] = byte(o*31+seed) ^ byte(o>>12)
	}
}

// pgaSum returns the first 8 bytes of the SHA-256 of b in hex.
func pgaSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func pgaErrno(err error) string {
	if err == nil {
		return "0"
	}
	if e, ok := err.(*errors.Error); ok {
		return fmt.Sprint(uint32(e.Errno()))
	}
	return err.Error()
}

func pgaErrText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// pgaRead reads fr of f through MapInternal and returns its errno and sum.
func pgaRead(f *pgalloc.MemoryFile, fr memmap.FileRange) (string, string) {
	bs, err := f.MapInternal(fr, hostarch.Read)
	if err != nil {
		return pgaErrno(err), "-"
	}
	buf := make([]byte, fr.Length())
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), bs); err != nil {
		return pgaErrno(err), "-"
	}
	return "0", pgaSum(buf)
}

func pgaNewFile(acct *usage.MemoryLocked) (*pgalloc.MemoryFile, error) {
	fd, err := memutil.CreateMemFD("pgallocasync-golden", 0)
	if err != nil {
		return nil, err
	}
	return pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "pgallocasync-golden"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           acct,
	})
}

// goldenPgallocAsync writes scripts.txt: scenarios that save MemoryFiles to
// a pages file and load them back with asynchronous page loading. Each
// scenario prints every input it draws, so the C# replay needs no random
// source:
//
//	scenario <name> <files> <maxRead> <maxRanges> <maxParallel> <throttled> <fail>
//	alloc <file> <len> <kind> <cg> <mode> => <range>
//	fill <file> <start> <end> <seed>
//	save => <meta bytes> <pages bytes> <meta sum> <pages sum>
//	load <file> => <error>
//	await <file> <start> <end> => <errno> <sum>
//	decref <file> <start> <end>
//	unthrottle
//	done => <pages file error> <file errors> <loading flags> <awaitall errnos>
//	check <file> <start> <end> => <errno> <sum>
//	state <file> => <accounting> ; <allocation stats>
//
// Results do not depend on timing: awaited reads return the saved bytes or
// the loader's error, and the final state is read after the loader ends and
// the releasers go idle.
func goldenPgallocAsync(dir string) error {
	pg := uint64(hostarch.PageSize)
	type scenario struct {
		name string
		fail string
	}
	scenarios := []scenario{
		{"basic", "none"}, {"multi", "none"}, {"ranges1", "none"}, {"parallel1", "none"},
		{"throttled", "none"}, {"bigread", "none"}, {"two", "none"}, {"decrefs", "none"},
		{"failshort", "short"}, {"failwait", "wait"}, {"twofail", "short"}, {"small", "none"},
	}
	var outErr error
	err := createText(filepath.Join(dir, "scripts.txt"), func(wr *bufio.Writer) {
		for _, sc := range scenarios {
			if outErr = pgaScenario(wr, sc.name, sc.fail, pg); outErr != nil {
				return
			}
		}
	})
	if outErr != nil {
		return outErr
	}
	return err
}

func pgaScenario(wr *bufio.Writer, name, fail string, pg uint64) error {
	h := fnv.New64a()
	h.Write([]byte(name))
	r := rand.New(rand.NewPCG(h.Sum64(), 503))
	nfiles := 1
	if name == "two" || name == "twofail" {
		nfiles = 2
	}
	maxRead := uint64(1+r.IntN(16)) * pg
	maxRanges := []int{1, 2, 16}[r.IntN(3)]
	maxParallel := []int{1, 2, 4}[r.IntN(3)]
	switch name {
	case "ranges1":
		maxRanges = 1
	case "parallel1":
		maxParallel = 1
	case "bigread":
		maxRead = 1 << 20
	case "small":
		maxRead = pg
	}
	throttled := name == "throttled" || r.IntN(4) == 0
	fmt.Fprintf(wr, "scenario %s %d %d %d %d %t %s\n", name, nfiles, maxRead, maxRanges, maxParallel, throttled, fail)

	type held struct {
		file int
		fr   memmap.FileRange
	}
	srcs := make([]*pgalloc.MemoryFile, nfiles)
	for i := range srcs {
		f, err := pgaNewFile(usage.NewMemoryLocked())
		if err != nil {
			return err
		}
		srcs[i] = f
	}
	var hs []held
	nalloc := 6 + r.IntN(10)
	for i := 0; i < nalloc; i++ {
		fi := r.IntN(nfiles)
		length := uint64(1+r.IntN(40)) * pg
		kind := usage.MemoryKind(1 + r.IntN(5))
		cg := uint32(r.IntN(3))
		mode := []pgalloc.AllocationMode{pgalloc.AllocateUncommitted, pgalloc.AllocateAndCommit, pgalloc.AllocateAndWritePopulate}[r.IntN(3)]
		fr, err := srcs[fi].Allocate(length, pgalloc.AllocOpts{Kind: kind, MemCgID: cg, Mode: mode})
		res := ""
		if err != nil {
			res = "err " + err.Error()
		} else {
			res = fr.String()
			hs = append(hs, held{fi, fr})
		}
		fmt.Fprintf(wr, "alloc %d %d %d %d %d => %s\n", fi, length, kind, cg, mode, res)
		if err != nil {
			continue
		}
		if r.IntN(4) != 0 {
			seed := uint64(r.IntN(1000))
			bs, err := srcs[fi].MapInternal(fr, hostarch.Write)
			if err != nil {
				return err
			}
			buf := make([]byte, fr.Length())
			pgaPattern(buf, fr.Start, seed)
			if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
				return err
			}
			fmt.Fprintf(wr, "fill %d %d %d %d\n", fi, fr.Start, fr.End, seed)
		}
	}

	// Save every file to one metadata stream and one pages file.
	var meta, pages bytes.Buffer
	saveDone := make(chan error, 1)
	apfs, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, 1<<20, 16, 4), func(err error) { saveDone <- err })
	if err != nil {
		return err
	}
	for _, f := range srcs {
		if err := f.SaveTo(context.Background(), &meta, &pgalloc.SaveOpts{PagesFile: apfs}); err != nil {
			return err
		}
	}
	apfs.MemoryFilesDone()
	if err := <-saveDone; err != nil {
		return err
	}
	// Record the saved bytes of every held range.
	want := make([]string, len(hs))
	for i, x := range hs {
		_, sum := pgaRead(srcs[x.file], x.fr)
		want[i] = sum
	}
	for _, f := range srcs {
		f.Destroy()
	}
	fmt.Fprintf(wr, "save => %d %d %s %s\n", meta.Len(), pages.Len(), pgaSum(meta.Bytes()), pgaSum(pages.Bytes()))

	// Load with asynchronous page loading.
	var ar stateio.AsyncReader = stateio.NewIOReader(bytes.NewReader(pages.Bytes()), maxRead, maxRanges, maxParallel)
	gate := make(chan struct{})
	if fail != "none" {
		ar = &pgaFailReader{ar, fail, gate}
	}
	apflDone := make(chan error, 1)
	apfl, err := pgalloc.StartAsyncPagesFileLoad(ar, func(err error) { apflDone <- err }, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: throttled})
	if err != nil {
		return err
	}
	accts := make([]*usage.MemoryLocked, nfiles)
	dsts := make([]*pgalloc.MemoryFile, nfiles)
	fileDone := make([]chan error, nfiles)
	opts := pgalloc.LoadOpts{PagesFile: apfl}
	metaR := bytes.NewReader(meta.Bytes())
	for i := range dsts {
		accts[i] = usage.NewMemoryLocked()
		f, err := pgaNewFile(accts[i])
		if err != nil {
			return err
		}
		dsts[i] = f
		fileDone[i] = make(chan error, 1)
		ch := fileDone[i]
		opts.DoneCallback = func(err error) { ch <- err }
		err = f.LoadFrom(context.Background(), metaR, &opts)
		fmt.Fprintf(wr, "load %d => %s\n", i, pgaErrText(err))
	}

	close(gate)

	// Operations while pages load.
	nops := 4 + r.IntN(8)
	for i := 0; i < nops && len(hs) > 0; i++ {
		switch op := r.IntN(10); {
		case op < 6:
			x := hs[r.IntN(len(hs))]
			n := x.fr.Length() / pg
			a := uint64(r.IntN(int(n)))
			b := a + 1 + uint64(r.IntN(int(n-a)))
			fr := memmap.FileRange{Start: x.fr.Start + a*pg, End: x.fr.Start + b*pg}
			e, sum := pgaRead(dsts[x.file], fr)
			fmt.Fprintf(wr, "await %d %d %d => %s %s\n", x.file, fr.Start, fr.End, e, sum)
		case op < 8 || name == "decrefs":
			j := r.IntN(len(hs))
			x := hs[j]
			hs = slices.Delete(hs, j, j+1)
			want = slices.Delete(want, j, j+1)
			dsts[x.file].DecRef(x.fr)
			fmt.Fprintf(wr, "decref %d %d %d\n", x.file, x.fr.Start, x.fr.End)
		default:
			apfl.Unthrottle()
			fmt.Fprintf(wr, "unthrottle\n")
		}
	}

	// End loading and wait for the loader.
	apfl.MemoryFilesDone()
	apflErr := <-apflDone
	line := fmt.Sprintf("done => %s", pgaErrText(apflErr))
	for i, f := range dsts {
		ferr := <-fileDone[i]
		line += fmt.Sprintf(" | %s %t %s", pgaErrText(ferr), f.IsAsyncLoading(), pgaErrno(f.AwaitLoadAll()))
	}
	fmt.Fprintln(wr, line)
	for _, f := range dsts {
		if err := f.WaitReleaserIdle(context.Background()); err != nil {
			return err
		}
	}
	if apflErr == nil {
		for i, x := range hs {
			e, sum := pgaRead(dsts[x.file], x.fr)
			match := sum == want[i]
			fmt.Fprintf(wr, "check %d %d %d => %s %s %t\n", x.file, x.fr.Start, x.fr.End, e, sum, match)
		}
	}
	for i, f := range dsts {
		st := f.AllocationStats()
		fmt.Fprintf(wr, "state %d => %s ; %d %d %d\n", i, pgAcct(accts[i]), st.AllocatedBytes, st.PendingReleaseBytes, f.TotalSize())
		f.Destroy()
	}
	return nil
}
