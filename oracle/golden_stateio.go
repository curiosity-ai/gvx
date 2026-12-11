package main

// Golden data for pkg/sentry/state/stateio. The driver runs the real
// FDReader, FDWriter, BufReader, and BufWriter over temporary files, plus
// BufReader and BufWriter over deterministic fake async files that log every
// call. Every line is "<command> => <result>"; the C# replay
// (tests/Gvx.Tests/StateioGoldenTests.cs) parses the command, runs the port,
// and compares the result. Random inputs are printed in the commands.
//
//	params <maxio> <maxpar> <size>            buffer geometry of BufReader
//	freader <len> <errat> <maxread> <maxpar> <size> <batch>
//	fread <n>                                 BufReader.Read over the fake
//	file <size>                               a new temporary file
//	fdreader <maxread> <maxranges> <maxpar> <mode>
//	fdr <id> r|rv <off> <lens>                FDReader.AddRead/AddReadv
//	fdwait                                    FDReader.Wait for all inflight
//	bufreader <bufsize> <maxread> <maxpar>    BufReader over FDReader
//	br <n>
//	fdwriter <maxwrite> <maxranges> <maxpar> <mode>
//	fdw <id> w|wv <lens>                      FDWriter.AddWrite/AddWritev
//	reserve <n>
//	bufwriter <bufsize> <maxwrite> <maxpar>   BufWriter over FDWriter
//	bw <n>
//	fwriter <maxwrite> <maxpar> <size> <failat> <batch>
//	fw <n>                                    BufWriter.Write over the fake
//	drop <lens> <n>                           LocalClientRanges.DropFirst
//	pages <cpus>                              default pages file reader

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
)

func init() { registerGolden("stateio", goldenStateio) }

func stateioErr(err error) string {
	var e syscall.Errno
	switch {
	case err == nil:
		return "nil"
	case err == io.EOF:
		return "EOF"
	case err == io.ErrShortWrite:
		return "shortwrite"
	case errors.As(err, &e):
		return strconv.Itoa(int(e))
	default:
		return "other"
	}
}

func stateioSum(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("%x", s[:8])
}

// stateioFileByte is the content of temporary files.
func stateioFileByte(i int) byte { return byte(i*13 + i>>9 + 5) }

// stateioFakeByte is the content of the fake reader.
func stateioFakeByte(i int) byte { return byte(i*7 + i>>8 + 1) }

// stateioSrcByte is the data that writers write: id selects a pattern.
func stateioSrcByte(id, i int) byte { return byte(id*31 + i*3 + i>>10) }

// stateioFakeReader is a deterministic AsyncReader. Reads complete when they
// are added; Wait returns them in order, max(min, min(batch, pending)) at a
// time.
type stateioFakeReader struct {
	stateio.AsyncReader // never called; supplies AddReadv
	stateio.NoRegisterClientFD
	length, errAt int
	maxRead       uint64
	maxPar, batch int
	pending       []stateio.Completion
	log           []string
}

func (r *stateioFakeReader) Close() error         { return nil }
func (r *stateioFakeReader) MaxReadBytes() uint64 { return r.maxRead }
func (r *stateioFakeReader) MaxRanges() int       { return 1 }
func (r *stateioFakeReader) MaxParallel() int     { return r.maxPar }
func (r *stateioFakeReader) NeedRegisterDestinationFD() bool {
	return false
}
func (r *stateioFakeReader) RegisterDestinationFD(fd int32, size uint64, settings []stateio.ClientFileRangeSetting) (stateio.DestinationFile, error) {
	return nil, nil
}

func (r *stateioFakeReader) AddRead(id int, off int64, _ stateio.DestinationFile, fr memmap.FileRange, dst []byte) {
	r.log = append(r.log, fmt.Sprintf("add:%d:%d:%d:%d", id, off, fr.Start, len(dst)))
	n := 0
	var err error
	for n < len(dst) {
		p := int(off) + n
		if r.errAt >= 0 && p >= r.errAt {
			err = syscall.EIO
			break
		}
		if p >= r.length {
			err = io.EOF
			break
		}
		dst[n] = stateioFakeByte(p)
		n++
	}
	r.pending = append(r.pending, stateio.Completion{ID: id, N: uint64(n), Err: err})
}

func (r *stateioFakeReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	k := max(minCompletions, min(r.batch, len(r.pending)))
	var ids []string
	for _, c := range r.pending[:k] {
		ids = append(ids, strconv.Itoa(c.ID))
	}
	r.log = append(r.log, fmt.Sprintf("wait:%d:%s", minCompletions, strings.Join(ids, "/")))
	cs = append(cs, r.pending[:k]...)
	r.pending = append([]stateio.Completion(nil), r.pending[k:]...)
	return cs, nil
}

func (r *stateioFakeReader) flush() string {
	s := strings.Join(r.log, ",")
	r.log = nil
	if s == "" {
		return "-"
	}
	return s
}

// stateioFakeWriter is a deterministic AsyncWriter that accepts failAt bytes
// and then fails with ENOSPC.
type stateioFakeWriter struct {
	stateio.AsyncWriter // never called; supplies AddWritev
	stateio.NoRegisterClientFD
	maxWrite      uint64
	maxPar, batch int
	failAt        int
	written       []byte
	pending       []stateio.Completion
	log           []string
}

func (w *stateioFakeWriter) Close() error          { return nil }
func (w *stateioFakeWriter) MaxWriteBytes() uint64 { return w.maxWrite }
func (w *stateioFakeWriter) MaxRanges() int        { return 1 }
func (w *stateioFakeWriter) MaxParallel() int      { return w.maxPar }
func (w *stateioFakeWriter) NeedRegisterSourceFD() bool {
	return false
}
func (w *stateioFakeWriter) RegisterSourceFD(fd int32, size uint64, settings []stateio.ClientFileRangeSetting) (stateio.SourceFile, error) {
	return nil, nil
}
func (w *stateioFakeWriter) Reserve(n uint64) { w.log = append(w.log, fmt.Sprintf("reserve:%d", n)) }
func (w *stateioFakeWriter) Finalize() error  { w.log = append(w.log, "finalize"); return nil }

func (w *stateioFakeWriter) AddWrite(id int, _ stateio.SourceFile, fr memmap.FileRange, src []byte) {
	w.log = append(w.log, fmt.Sprintf("add:%d:%d:%d", id, fr.Start, len(src)))
	n := len(src)
	var err error
	if room := w.failAt - len(w.written); n > room {
		n = max(room, 0)
		err = syscall.ENOSPC
	}
	w.written = append(w.written, src[:n]...)
	w.pending = append(w.pending, stateio.Completion{ID: id, N: uint64(n), Err: err})
}

func (w *stateioFakeWriter) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	k := max(minCompletions, min(w.batch, len(w.pending)))
	var ids []string
	for _, c := range w.pending[:k] {
		ids = append(ids, strconv.Itoa(c.ID))
	}
	w.log = append(w.log, fmt.Sprintf("wait:%d:%s", minCompletions, strings.Join(ids, "/")))
	cs = append(cs, w.pending[:k]...)
	w.pending = append([]stateio.Completion(nil), w.pending[k:]...)
	return cs, nil
}

func (w *stateioFakeWriter) flush() string {
	s := strings.Join(w.log, ",")
	w.log = nil
	if s == "" {
		return "-"
	}
	return s
}

// stateioLogWriter logs the AddWrite calls that BufWriter makes on a real
// FDWriter.
type stateioLogWriter struct {
	*stateio.FDWriter
	log []string
}

func (w *stateioLogWriter) AddWrite(id int, sf stateio.SourceFile, fr memmap.FileRange, src []byte) {
	w.log = append(w.log, fmt.Sprintf("%d:%d:%d", id, fr.Start, len(src)))
	w.FDWriter.AddWrite(id, sf, fr, src)
}

func stateioInts(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ",") {
		v, err := strconv.Atoi(p)
		if err != nil {
			panic(err)
		}
		out = append(out, v)
	}
	return out
}

func stateioJoin(v []int) string {
	var s []string
	for _, x := range v {
		s = append(s, strconv.Itoa(x))
	}
	return strings.Join(s, ",")
}

// stateioIovecs builds a []unix.Iovec (an internal type) through reflection.
func stateioIovecs(t reflect.Type, buf []byte, off int, lens []int) reflect.Value {
	iovs := reflect.MakeSlice(t, 0, len(lens))
	p := off
	for _, n := range lens {
		iov := reflect.New(t.Elem()).Elem()
		iov.FieldByName("Len").SetUint(uint64(n))
		iov.FieldByName("Base").Set(reflect.ValueOf(&buf[p]))
		iovs = reflect.Append(iovs, iov)
		p += n
	}
	return iovs
}

func stateioOpen(path string, mode string) int32 {
	flags := syscall.O_RDWR
	switch mode {
	case "ro":
		flags = syscall.O_RDONLY
	case "wo":
		flags = syscall.O_WRONLY
	case "bad":
		return -1
	}
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	return int32(fd)
}

func goldenStateio(dir string) error {
	tmp, err := os.MkdirTemp("", "gvx-stateio-golden-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	r := rand.New(rand.NewPCG(71, 72))
	var lines []string
	emit := func(cmd, res string) { lines = append(lines, cmd+" => "+res) }

	// BufReader and BufWriter buffer geometry.
	paramCases := [][3]int{
		{4096, 4, 0}, {4096, 4, -1}, {1 << 20, 64, 0}, {64 << 20, 2, 0}, {4096, 4, 8192}, {4096, 4, 8191},
		{4096, 4, 4096}, {4096, 4, 1}, {4096, 1, 100}, {4096, 1, 8192}, {4096, 8, 40000}, {4096, 3, 1 << 20},
		{100, 5, 150}, {1, 1, 0}, {1, 2, 1}, {7, 2, 13},
	}
	for i := 0; i < 8; i++ {
		paramCases = append(paramCases, [3]int{1 + r.IntN(20000), 1 + r.IntN(40), r.IntN(100000) - 1000})
	}
	for _, c := range paramCases {
		f := &stateioFakeReader{errAt: -1, maxRead: uint64(c[0]), maxPar: c[1], batch: 1 << 30}
		br, err := stateio.NewBufReader(f, c[2])
		if err != nil {
			return err
		}
		if _, err := br.Read(make([]byte, 1)); err != io.EOF {
			return fmt.Errorf("params: %v", err)
		}
		chunk, n := 0, 0
		for _, l := range f.log {
			if strings.HasPrefix(l, "add:") {
				p := strings.Split(l, ":")
				chunk, _ = strconv.Atoi(p[4])
				n++
			}
		}
		br.Close()
		emit(fmt.Sprintf("params %d %d %d", c[0], c[1], c[2]), fmt.Sprintf("chunk=%d n=%d", chunk, n))
	}

	// BufReader over the fake reader.
	for round := 0; round < 12; round++ {
		length := r.IntN(30000)
		errAt := -1
		if round%3 == 2 {
			errAt = r.IntN(length + 1)
		}
		maxRead := 1 + r.IntN(5000)
		maxPar := 1 + r.IntN(6)
		size := r.IntN(20000) - 2000
		batch := r.IntN(4)
		f := &stateioFakeReader{length: length, errAt: errAt, maxRead: uint64(maxRead), maxPar: maxPar, batch: batch}
		br, err := stateio.NewBufReader(f, size)
		if err != nil {
			return err
		}
		emit(fmt.Sprintf("freader %d %d %d %d %d %d", length, errAt, maxRead, maxPar, size, batch), "ok")
		for step := 0; step < 40; step++ {
			n := r.IntN(6000)
			if step%7 == 3 {
				n = 0
			}
			buf := make([]byte, n)
			got, err := br.Read(buf)
			emit(fmt.Sprintf("fread %d", n), fmt.Sprintf("n=%d err=%s data=%s log=%s", got, stateioErr(err), stateioSum(buf[:got]), f.flush()))
			if err != nil && step%2 == 0 {
				break
			}
		}
		emit("fclose", stateioErr(br.Close()))
	}

	// FDReader on a real file.
	iovType := reflect.TypeOf((*stateio.FDReader).AddReadv).In(6)
	const slot = 1 << 16
	fileN := 0
	newFile := func(size int) string {
		fileN++
		p := filepath.Join(tmp, fmt.Sprintf("f%d", fileN))
		b := make([]byte, size)
		for i := range b {
			b[i] = stateioFileByte(i)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			panic(err)
		}
		emit(fmt.Sprintf("file %d", size), "ok")
		return p
	}
	for round := 0; round < 6; round++ {
		size := r.IntN(200000)
		path := newFile(size)
		mode := []string{"rw", "ro", "wo"}[round%3]
		maxRead := uint64(1 + r.IntN(1<<20))
		if round == 4 {
			maxRead = 1 << 40
		}
		maxRanges := 1 + r.IntN(2000)
		maxPar := 1 + r.IntN(8)
		fr := stateio.NewFDReader(stateioOpen(path, mode), maxRead, maxRanges, maxPar)
		emit(fmt.Sprintf("fdreader %d %d %d %s", maxRead, maxRanges, maxPar, mode), fmt.Sprintf("maxread=%d ranges=%d par=%d reg=%t", fr.MaxReadBytes(), fr.MaxRanges(), fr.MaxParallel(), fr.NeedRegisterDestinationFD()))
		buf := make([]byte, maxPar*slot)
		for batch := 0; batch < 4; batch++ {
			k := 1 + r.IntN(maxPar)
			for id := 0; id < k; id++ {
				off := r.IntN(size + 5000)
				if r.IntN(2) == 0 {
					n := 1 + r.IntN(slot-1)
					emit(fmt.Sprintf("fdr %d r %d %d", id, off, n), "ok")
					fr.AddRead(id, int64(off), nil, memmap.FileRange{}, buf[id*slot:id*slot+n])
				} else {
					nv := 1 + r.IntN(4)
					var lens []int
					total := 0
					for v := 0; v < nv; v++ {
						n := 1 + r.IntN(slot/4-1)
						lens = append(lens, n)
						total += n
					}
					emit(fmt.Sprintf("fdr %d rv %d %s", id, off, stateioJoin(lens)), "ok")
					reflect.ValueOf(fr.AddReadv).Call([]reflect.Value{
						reflect.ValueOf(id), reflect.ValueOf(int64(off)), reflect.ValueOf(uint64(total)),
						reflect.Zero(reflect.TypeOf((*stateio.DestinationFile)(nil)).Elem()),
						reflect.Zero(reflect.TypeOf([]memmap.FileRange(nil))),
						stateioIovecs(iovType, buf, id*slot, lens),
					})
				}
			}
			cs, err := fr.Wait(nil, k)
			if len(cs) != k {
				return fmt.Errorf("fdwait: %d completions, want %d", len(cs), k)
			}
			res := make([]string, k)
			for _, c := range cs {
				res[c.ID] = fmt.Sprintf("%d:%d:%s", c.ID, c.N, stateioErr(c.Err))
			}
			emit("fdwait", fmt.Sprintf("%s %s data=%s", stateioErr(err), strings.Join(res, ","), stateioSum(buf)))
			clear(buf)
		}
		emit("fdclose", stateioErr(fr.Close()))
	}

	// BufReader over FDReader.
	for round := 0; round < 5; round++ {
		size := r.IntN(300000)
		path := newFile(size)
		bufSize := r.IntN(100000) - 1000
		maxRead := uint64(1 + r.IntN(40000))
		maxPar := 1 + r.IntN(6)
		br, err := stateio.NewBufReader(stateio.NewFDReader(stateioOpen(path, "ro"), maxRead, 1, maxPar), bufSize)
		if err != nil {
			return err
		}
		emit(fmt.Sprintf("bufreader %d %d %d", bufSize, maxRead, maxPar), "ok")
		for {
			n := r.IntN(30000)
			buf := make([]byte, n)
			got, err := br.Read(buf)
			emit(fmt.Sprintf("br %d", n), fmt.Sprintf("n=%d err=%s data=%s", got, stateioErr(err), stateioSum(buf[:got])))
			if err != nil {
				break
			}
		}
		emit("brclose", stateioErr(br.Close()))
	}

	fileState := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		return fmt.Sprintf("%d:%s", len(b), stateioSum(b))
	}

	// FDWriter on a real file.
	for round := 0; round < 6; round++ {
		path := newFile(0)
		mode := []string{"rw", "wo", "ro", "rw", "bad", "rw"}[round]
		maxWrite := uint64(1 + r.IntN(1<<20))
		if round == 5 {
			maxWrite = 1 << 40
		}
		maxRanges := 1 + r.IntN(2000)
		maxPar := 1 + r.IntN(8)
		fw := stateio.NewFDWriter(stateioOpen(path, mode), maxWrite, maxRanges, maxPar)
		emit(fmt.Sprintf("fdwriter %d %d %d %s", maxWrite, maxRanges, maxPar, mode), fmt.Sprintf("maxwrite=%d ranges=%d par=%d reg=%t", fw.MaxWriteBytes(), fw.MaxRanges(), fw.MaxParallel(), fw.NeedRegisterSourceFD()))
		buf := make([]byte, maxPar*slot)
		for batch := 0; batch < 4; batch++ {
			if batch == 2 {
				n := uint64(r.IntN(300000))
				emit(fmt.Sprintf("reserve %d", n), "ok")
				fw.Reserve(n)
			}
			k := 1 + r.IntN(maxPar)
			for id := 0; id < k; id++ {
				if r.IntN(2) == 0 {
					n := 1 + r.IntN(slot-1)
					for i := 0; i < n; i++ {
						buf[id*slot+i] = stateioSrcByte(id+batch*8, i)
					}
					emit(fmt.Sprintf("fdw %d w %d", id, n), "ok")
					fw.AddWrite(id, nil, memmap.FileRange{}, buf[id*slot:id*slot+n])
				} else {
					nv := 1 + r.IntN(4)
					var lens []int
					total := 0
					for v := 0; v < nv; v++ {
						n := 1 + r.IntN(slot/4-1)
						lens = append(lens, n)
						total += n
					}
					for i := 0; i < total; i++ {
						buf[id*slot+i] = stateioSrcByte(id+batch*8, i)
					}
					emit(fmt.Sprintf("fdw %d wv %s", id, stateioJoin(lens)), "ok")
					reflect.ValueOf(fw.AddWritev).Call([]reflect.Value{
						reflect.ValueOf(id), reflect.ValueOf(uint64(total)),
						reflect.Zero(reflect.TypeOf((*stateio.SourceFile)(nil)).Elem()),
						reflect.Zero(reflect.TypeOf([]memmap.FileRange(nil))),
						stateioIovecs(iovType, buf, id*slot, lens),
					})
				}
			}
			cs, err := fw.Wait(nil, k)
			if len(cs) != k {
				return fmt.Errorf("fdwwait: %d completions, want %d", len(cs), k)
			}
			res := make([]string, k)
			for _, c := range cs {
				res[c.ID] = fmt.Sprintf("%d:%d:%s", c.ID, c.N, stateioErr(c.Err))
			}
			emit("fdwwait", fmt.Sprintf("%s %s file=%s", stateioErr(err), strings.Join(res, ","), fileState(path)))
		}
		emit("fdwfinalize", stateioErr(fw.Finalize()))
		emit("fdwclose", stateioErr(fw.Close()))
		emit("fdwclose", stateioErr(fw.Close()))
	}

	// BufWriter over FDWriter.
	for round := 0; round < 5; round++ {
		path := newFile(0)
		bufSize := r.IntN(100000) - 1000
		maxWrite := uint64(1 + r.IntN(40000))
		maxPar := 1 + r.IntN(6)
		lw := &stateioLogWriter{FDWriter: stateio.NewFDWriter(stateioOpen(path, "rw"), maxWrite, 1, maxPar)}
		bw, err := stateio.NewBufWriter(lw, bufSize)
		if err != nil {
			return err
		}
		emit(fmt.Sprintf("bufwriter %d %d %d", bufSize, maxWrite, maxPar), "ok")
		pos := 0
		steps := 1 + r.IntN(25)
		for step := 0; step < steps; step++ {
			n := r.IntN(30000)
			buf := make([]byte, n)
			for i := range buf {
				buf[i] = stateioFakeByte(pos + i)
			}
			got, err := bw.Write(buf)
			pos += got
			emit(fmt.Sprintf("bw %d", n), fmt.Sprintf("n=%d err=%s", got, stateioErr(err)))
		}
		err = bw.Close()
		emit("bwclose", fmt.Sprintf("%s file=%s adds=%s", stateioErr(err), fileState(path), strings.Join(lw.log, ",")))
	}

	// BufWriter over the fake writer.
	for round := 0; round < 10; round++ {
		maxWrite := 1 + r.IntN(5000)
		maxPar := 1 + r.IntN(6)
		size := r.IntN(20000) - 2000
		failAt := r.IntN(40000)
		if round%3 == 0 {
			failAt = 1 << 30
		}
		batch := r.IntN(4)
		f := &stateioFakeWriter{maxWrite: uint64(maxWrite), maxPar: maxPar, failAt: failAt, batch: batch}
		bw, err := stateio.NewBufWriter(f, size)
		if err != nil {
			return err
		}
		emit(fmt.Sprintf("fwriter %d %d %d %d %d", maxWrite, maxPar, size, failAt, batch), "ok")
		pos := 0
		steps := 1 + r.IntN(30)
		for step := 0; step < steps; step++ {
			n := r.IntN(6000)
			buf := make([]byte, n)
			for i := range buf {
				buf[i] = stateioFakeByte(pos + i)
			}
			got, err := bw.Write(buf)
			pos += got
			emit(fmt.Sprintf("fw %d", n), fmt.Sprintf("n=%d err=%s log=%s", got, stateioErr(err), f.flush()))
		}
		err = bw.Close()
		emit("fwclose", fmt.Sprintf("%s written=%d:%s log=%s", stateioErr(err), len(f.written), stateioSum(f.written), f.flush()))
	}

	// LocalClientRanges.DropFirst.
	base := make([]byte, 1<<16)
	addr := func(b []byte) int {
		return int(reflect.ValueOf(&b[0]).Pointer() - reflect.ValueOf(&base[0]).Pointer())
	}
	describe := func(lcr stateio.LocalClientRanges) string {
		if lcr.Mapping != nil {
			return fmt.Sprintf("mapping %d:%d", addr(lcr.Mapping), len(lcr.Mapping))
		}
		if lcr.Iovecs == nil {
			return "none"
		}
		var parts []string
		for i := 0; i < lcr.NumMappings(); i++ {
			v := reflect.ValueOf(lcr.Iovecs).Index(i)
			p := int(v.FieldByName("Base").Pointer() - reflect.ValueOf(&base[0]).Pointer())
			parts = append(parts, fmt.Sprintf("%d:%d", p, v.FieldByName("Len").Uint()))
		}
		return "iovecs " + strings.Join(parts, ",")
	}
	lcrType := reflect.TypeOf(stateio.LocalClientRanges{}).Field(1).Type
	for i := 0; i < 30; i++ {
		nv := 1 + r.IntN(4)
		var lens []int
		total := 0
		for v := 0; v < nv; v++ {
			n := 1 + r.IntN(1000)
			lens = append(lens, n)
			total += n
		}
		n := r.IntN(total + 50)
		var lcr stateio.LocalClientRanges
		if nv == 1 && i%2 == 0 {
			lcr = stateio.LocalClientMapping(base[100 : 100+lens[0]])
			emit(fmt.Sprintf("drop m%d %d", lens[0], n), describe(lcr.DropFirst(uint64(n))))
			continue
		}
		reflect.ValueOf(&lcr).Elem().Field(1).Set(stateioIovecs(lcrType, base, 100, lens))
		emit(fmt.Sprintf("drop %s %d", stateioJoin(lens), n), describe(lcr.DropFirst(uint64(n))))
	}

	// Pages file readers and writers.
	path := newFile(0)
	for _, cpus := range []int{0, 1, 3, 4, 5, 8, 12, 13, 64} {
		fr := stateio.NewPagesFileFDReaderDefault(stateioOpen(path, "ro"), cpus)
		emit(fmt.Sprintf("pages %d", cpus), fmt.Sprintf("maxread=%d ranges=%d par=%d", fr.MaxReadBytes(), fr.MaxRanges(), fr.MaxParallel()))
		fr.Close()
	}
	fr := stateio.NewPagesFileFDReader(stateioOpen(path, "ro"), 1<<20, 3)
	emit("pagesr 1048576 3", fmt.Sprintf("maxread=%d ranges=%d par=%d", fr.MaxReadBytes(), fr.MaxRanges(), fr.MaxParallel()))
	fr.Close()
	fw := stateio.NewPagesFileFDWriterDefault(stateioOpen(path, "rw"))
	emit("pagesw", fmt.Sprintf("maxwrite=%d ranges=%d par=%d", fw.MaxWriteBytes(), fw.MaxRanges(), fw.MaxParallel()))
	fw.Close()
	fw = stateio.NewPagesFileFDWriter(stateioOpen(path, "rw"), 1<<13, 2)
	emit("pageswn 8192 2", fmt.Sprintf("maxwrite=%d ranges=%d par=%d", fw.MaxWriteBytes(), fw.MaxRanges(), fw.MaxParallel()))
	fw.Close()

	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			w.WriteString(l)
			w.WriteByte('\n')
		}
	})
}
