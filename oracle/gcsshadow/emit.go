//go:build ignore

// This file is not part of the oracle build. oracle/golden_gcs.go copies it
// with fake.go into a temporary module nested under z.gfire.dev/gvx and
// runs it with the output directory as its argument.
//
// gcs.txt drives the real runsc/checkpointgofer/gcs Reader, Writer,
// ParallelWriter, and FileServer, over the real cloud.google.com/go/storage
// HTTP client, against gcsFake. gofer.txt runs the checkpoint gofer's
// server stack (gcs.FileServer behind stateipc.AsyncFileServer and a urpc
// server, as runsc/checkpointgofer/main.go builds it) with the real
// stateipc client through a recording relay. Lines:
//
//	== <scenario>
//	res <text>           a result the driver saw
//	gcs <line>           one request to the fake (sorted per step)
//	obj <line>           the fake's objects after a scenario
//	rpc <up|down> <hex message> <fds>   urpc traffic
//
// cli.txt holds the exit status and standard error of the real checkpoint
// gofer binary for command lines that fail before serving.

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/storage"
	"golang.org/x/oauth2"
	"golang.org/x/sys/unix"
	xunix "z.gfire.dev/gvx/internal/xsys/unix"
	"google.golang.org/api/option"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/state/stateipc"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
	"z.gfire.dev/gvx/runsc/checkpointgofer/gcs"
)

func main() {
	out := os.Args[1]
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	fake := newGCSFake("bkt")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	os.Setenv("STORAGE_EMULATOR_HOST", srv.URL)
	must(writeFile(filepath.Join(out, "gcs.txt"), func(w *bufio.Writer) { gcsScenarios(w, fake) }))
	must(writeFile(filepath.Join(out, "gofer.txt"), func(w *bufio.Writer) { goferScenarios(w, fake) }))
	must(writeFile(filepath.Join(out, "cli.txt"), cliScenarios))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func writeFile(p string, fn func(w *bufio.Writer)) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

// newClient builds the client gcs.NewFileServer builds for a token.
func newClient(ctx context.Context) *storage.Client {
	c, err := storage.NewClient(ctx,
		option.WithHTTPClient(&http.Client{Transport: &oauth2.Transport{
			Base:   &http.Transport{},
			Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
		}}),
		storage.WithJSONReads())
	must(err)
	return c
}

// errText classifies an error as the stateipc layer sees it.
func errText(err error) string {
	var errno unix.Errno
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, io.EOF):
		return "EOF"
	case errors.As(err, &errno):
		return fmt.Sprintf("errno%d", int(errno))
	default:
		return "other"
	}
}

func completions(cs []stateio.Completion) string {
	sort.Slice(cs, func(i, j int) bool { return cs[i].ID < cs[j].ID })
	var parts []string
	for _, c := range cs {
		parts = append(parts, fmt.Sprintf("%d/%d/%s", c.ID, c.N, errText(c.Err)))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

// pattern returns n bytes of a pattern seeded by seed.
func pattern(seed, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed*31 + i*7 + i/251)
	}
	return b
}

func flushLog(w *bufio.Writer, fake *gcsFake) {
	for _, l := range fake.takeLog() {
		fmt.Fprintf(w, "gcs %s\n", l)
	}
}

func flushObjects(w *bufio.Writer, fake *gcsFake) {
	for _, l := range fake.objects() {
		fmt.Fprintf(w, "obj %s\n", l)
	}
}

func scenario(w *bufio.Writer, fake *gcsFake, name string) {
	fake.mu.Lock()
	fake.objs = map[string]*gcsObj{}
	fake.uploads = map[string]*gcsUpload{}
	fake.faults = nil
	fake.nup = 0
	fake.battrs = `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD"}`
	fake.mu.Unlock()
	fmt.Fprintf(w, "== %s\n", name)
}

// readAll waits for n completions.
func waitN(wt interface {
	Wait([]stateio.Completion, int) ([]stateio.Completion, error)
}, n int) []stateio.Completion {
	var cs []stateio.Completion
	for len(cs) < n {
		var err error
		cs, err = wt.Wait(cs, n-len(cs))
		must(err)
	}
	return cs
}

func gcsScenarios(w *bufio.Writer, fake *gcsFake) {
	ctx := context.Background()
	client := newClient(ctx)
	bkt := client.Bucket("bkt")

	// Ranged reads, short reads at the end, and reads past the end.
	scenario(w, fake, "reader")
	fake.put("dir/pages.img", pattern(1, 1000))
	r := gcs.NewReader(ctx, bkt.Object("dir/pages.img"), 256, 4, 3)
	fmt.Fprintf(w, "res limits %d %d %d\n", r.MaxReadBytes(), r.MaxRanges(), r.MaxParallel())
	b0, b1, b2, b4 := make([]byte, 100), make([]byte, 200), make([]byte, 10), make([]byte, 1)
	b3 := make([]byte, 70)
	r.AddRead(0, 0, nil, memmap.FileRange{}, b0)
	r.AddRead(1, 900, nil, memmap.FileRange{}, b1)
	r.AddRead(2, 1000, nil, memmap.FileRange{}, b2)
	cs := waitN(r, 3)
	r.AddReadv(3, 50, 70, nil, nil, []xunix.Iovec{iovec(b3[:30]), iovec(b3[30:])})
	r.AddRead(4, 999, nil, memmap.FileRange{}, b4)
	cs = append(cs, waitN(r, 2)...)
	fmt.Fprintf(w, "res reads %s\n", completions(cs))
	for i, b := range [][]byte{b0, b1, b2, b3, b4} {
		fmt.Fprintf(w, "res data%d %s\n", i, hex.EncodeToString(b))
	}
	fmt.Fprintf(w, "res close %s\n", errText(r.Close()))
	flushLog(w, fake)

	scenario(w, fake, "reader-errors")
	fake.put("dir/secret.img", pattern(2, 10))
	fake.fault("media", "secret", 403, -1)
	r = gcs.NewReader(ctx, bkt.Object("dir/missing.img"), 64, 1, 1)
	r.AddRead(0, 0, nil, memmap.FileRange{}, make([]byte, 5))
	fmt.Fprintf(w, "res missing %s\n", completions(waitN(r, 1)))
	r.Close()
	r = gcs.NewReader(ctx, bkt.Object("dir/secret.img"), 64, 1, 1)
	r.AddRead(0, 0, nil, memmap.FileRange{}, make([]byte, 5))
	fmt.Fprintf(w, "res forbidden %s\n", completions(waitN(r, 1)))
	r.Close()
	flushLog(w, fake)

	// Writer: one multipart request below a chunk, resumable above it.
	for _, tc := range []struct {
		name  string
		sizes []int
		fault string
	}{
		{"writer-small", []int{100, 200, 300}, ""},
		{"writer-large", []int{100000, 100000, 100000, 100000, 100000, 100000}, ""},
		{"writer-exact", []int{262144, 262144}, ""},
		{"writer-forbidden-multipart", []int{10}, "multipart"},
		{"writer-forbidden-resumable", []int{300000}, "resumable"},
		{"writer-forbidden-chunk", []int{300000}, "chunk"},
		{"writer-empty", nil, ""},
	} {
		scenario(w, fake, tc.name)
		if tc.fault != "" {
			fake.fault(tc.fault, "", 403, -1)
		}
		wr := gcs.NewWriter(ctx, bkt.Object("dir/checkpoint.img"), 256<<10, 1, 2)
		fmt.Fprintf(w, "res limits %d %d %d\n", wr.MaxWriteBytes(), wr.MaxRanges(), wr.MaxParallel())
		var all []stateio.Completion
		for i, n := range tc.sizes {
			if i >= 2 {
				all = append(all, waitN(wr, 1)...)
			}
			wr.AddWrite(i, nil, memmap.FileRange{}, pattern(i, n))
		}
		all = append(all, waitN(wr, len(tc.sizes)-len(all))...)
		fmt.Fprintf(w, "res writes %s\n", completions(all))
		fmt.Fprintf(w, "res finalize %s\n", errText(wr.Finalize()))
		fmt.Fprintf(w, "res close %s\n", errText(wr.Close()))
		flushLog(w, fake)
		flushObjects(w, fake)
	}

	// Writer closed without Finalize: the upload is canceled.
	scenario(w, fake, "writer-close")
	wr := gcs.NewWriter(ctx, bkt.Object("dir/checkpoint.img"), 256<<10, 1, 2)
	wr.AddWrite(0, nil, memmap.FileRange{}, pattern(0, 100))
	fmt.Fprintf(w, "res writes %s\n", completions(waitN(wr, 1)))
	fmt.Fprintf(w, "res close %s\n", errText(wr.Close()))
	flushLog(w, fake)
	flushObjects(w, fake)

	// Writer with vectored writes.
	scenario(w, fake, "writer-writev")
	wr = gcs.NewWriter(ctx, bkt.Object("dir/multi.img"), 256<<10, 4, 1)
	v0, v1 := pattern(5, 40), pattern(6, 24)
	wr.AddWritev(0, 64, nil, nil, []xunix.Iovec{iovec(v0), iovec(v1)})
	fmt.Fprintf(w, "res writes %s\n", completions(waitN(wr, 1)))
	fmt.Fprintf(w, "res finalize %s\n", errText(wr.Finalize()))
	fmt.Fprintf(w, "res close %s\n", errText(wr.Close()))
	flushLog(w, fake)
	flushObjects(w, fake)

	// ParallelWriter.
	for _, tc := range []struct {
		name   string
		n      int
		op     string
		status int
	}{
		{"parallel-0", 0, "", 0},
		{"parallel-1", 1, "", 0},
		{"parallel-1-copy", 1, "move", 400},
		{"parallel-2", 2, "", 0},
		{"parallel-33", 33, "", 0},
		{"parallel-70", 70, "", 0},
		{"parallel-1100", 1100, "", 0},
		{"parallel-40-compose-forbidden", 40, "compose", 403},
		{"parallel-0-forbidden", 0, "multipart", 403},
		{"parallel-5-compose-failed", 5, "compose", 400},
	} {
		scenario(w, fake, tc.name)
		if tc.op != "" {
			fake.fault(tc.op, "", tc.status, -1)
		}
		pw, err := gcs.NewParallelWriter(ctx, bkt, bkt.Object("dir/pages.img"), 64, 2, 8)
		must(err)
		fmt.Fprintf(w, "res limits %d %d %d\n", pw.MaxWriteBytes(), pw.MaxRanges(), pw.MaxParallel())
		var all []stateio.Completion
		for i := 0; i < tc.n; i++ {
			if i-len(all) >= 8 {
				all = append(all, waitN(pw, 1)...)
			}
			if i%3 == 2 {
				a, b := pattern(i, 1+i%4), pattern(i+1000, 2)
				pw.AddWritev(i, uint64(len(a)+len(b)), nil, nil, []xunix.Iovec{iovec(a), iovec(b)})
			} else {
				pw.AddWrite(i, nil, memmap.FileRange{}, pattern(i, 1+i%5))
			}
		}
		all = append(all, waitN(pw, tc.n-len(all))...)
		fmt.Fprintf(w, "res writes %s\n", completions(all))
		fmt.Fprintf(w, "res finalize %s\n", errText(pw.Finalize()))
		fmt.Fprintf(w, "res close %s\n", errText(pw.Close()))
		flushLog(w, fake)
		flushObjects(w, fake)
	}

	// ParallelWriter closed without Finalize deletes its parts. (With a
	// finished compose, Close dereferences the parts that compose cleared
	// and panics, so the scenario stays below 32 parts.)
	scenario(w, fake, "parallel-close")
	pw, err := gcs.NewParallelWriter(ctx, bkt, bkt.Object("dir/pages.img"), 64, 2, 8)
	must(err)
	var all []stateio.Completion
	for i := 0; i < 20; i++ {
		if i-len(all) >= 8 {
			all = append(all, waitN(pw, 1)...)
		}
		pw.AddWrite(i, nil, memmap.FileRange{}, pattern(i, 3))
	}
	all = append(all, waitN(pw, 20-len(all))...)
	fmt.Fprintf(w, "res writes %s\n", completions(all))
	fmt.Fprintf(w, "res close %s\n", errText(pw.Close()))
	flushLog(w, fake)
	flushObjects(w, fake)
	client.Close()

	fileServerScenarios(w, fake)
}

func iovec(b []byte) xunix.Iovec {
	var v xunix.Iovec
	v.Base = &b[0]
	v.SetLen(len(b))
	return v
}

var allPaths = []string{"checkpoint.img", "fscheckpoint.pb", "multitar.img", "pages_meta.img", "pages.img", "other.img"}

func fileServerScenarios(w *bufio.Writer, fake *gcsFake) {
	ctx := context.Background()
	tok := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})

	scenario(w, fake, "fileserver-nobucket")
	_, err := gcs.NewFileServer(ctx, &gcs.FileServerOptions{TokenSource: tok})
	fmt.Fprintf(w, "res new %v\n", err)

	// Permission matrix. PCU is disabled so OpenWrite sends nothing.
	for mask := 0; mask < 16; mask++ {
		scenario(w, fake, fmt.Sprintf("fileserver-perm-%d", mask))
		fs, err := gcs.NewFileServer(ctx, &gcs.FileServerOptions{
			AllowCheckpointReads:    mask&1 != 0,
			AllowCheckpointWrites:   mask&2 != 0,
			AllowFSCheckpointReads:  mask&4 != 0,
			AllowFSCheckpointWrites: mask&8 != 0,
			TokenSource:             tok,
			Bucket:                  "bkt",
			ObjectPrefix:            "ck/",
			ParallelCompositeUpload: gcs.ParallelCompositeUploadDisable,
		})
		must(err)
		for _, p := range allPaths {
			ar, err := fs.OpenRead(p)
			rs := errText(err)
			if err == nil {
				rs = fmt.Sprintf("%d/%d/%d", ar.MaxReadBytes(), ar.MaxRanges(), ar.MaxParallel())
				ar.Close()
			}
			aw, err := fs.OpenWrite(p)
			ws := errText(err)
			if err == nil {
				ws = fmt.Sprintf("%d/%d/%d", aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel())
				aw.Close()
			}
			fmt.Fprintf(w, "res %s r=%s w=%s\n", p, rs, ws)
		}
		fs.Destroy()
		flushLog(w, fake)
	}

	// Parallel composite upload decisions.
	for _, tc := range []struct {
		name  string
		mode  gcs.ParallelCompositeUploadMode
		attrs string
		fault bool
	}{
		{"pcu-standard", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD"}`, false},
		{"pcu-nearline", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"NEARLINE"}`, false},
		{"pcu-retention", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD","retentionPolicy":{"retentionPeriod":"3600","effectiveTime":"2024-01-01T00:00:00Z"}}`, false},
		{"pcu-hold", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD","defaultEventBasedHold":true}`, false},
		{"pcu-softdelete", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD","softDeletePolicy":{"retentionDurationSeconds":"604800","effectiveTime":"2024-01-01T00:00:00Z"}}`, false},
		{"pcu-softdelete-zero", gcs.ParallelCompositeUploadSafe, `{"kind":"storage#bucket","name":"bkt","storageClass":"STANDARD","softDeletePolicy":{"retentionDurationSeconds":"0"}}`, false},
		{"pcu-forbidden", gcs.ParallelCompositeUploadSafe, "", true},
		{"pcu-disable", gcs.ParallelCompositeUploadDisable, "", false},
		{"pcu-force", gcs.ParallelCompositeUploadForce, `{"kind":"storage#bucket","name":"bkt","storageClass":"NEARLINE"}`, false},
	} {
		scenario(w, fake, tc.name)
		if tc.attrs != "" {
			fake.mu.Lock()
			fake.battrs = tc.attrs
			fake.mu.Unlock()
		}
		if tc.fault {
			fake.fault("bucket", "", 403, -1)
		}
		fs, err := gcs.NewFileServer(ctx, &gcs.FileServerOptions{
			AllowCheckpointWrites:   true,
			TokenSource:             tok,
			Bucket:                  "bkt",
			ObjectPrefix:            "ck/",
			ParallelCompositeUpload: tc.mode,
		})
		must(err)
		aw, err := fs.OpenWrite("pages.img")
		must(err)
		kind := "writer"
		if _, ok := aw.(*gcs.ParallelWriter); ok {
			kind = "parallel"
		}
		fmt.Fprintf(w, "res pages %s %d/%d/%d\n", kind, aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel())
		aw.AddWrite(0, nil, memmap.FileRange{}, pattern(9, 50))
		aw.AddWrite(1, nil, memmap.FileRange{}, pattern(10, 60))
		fmt.Fprintf(w, "res writes %s\n", completions(waitN(aw, 2)))
		fmt.Fprintf(w, "res finalize %s\n", errText(aw.Finalize()))
		fmt.Fprintf(w, "res close %s\n", errText(aw.Close()))
		fs.Destroy()
		flushLog(w, fake)
		flushObjects(w, fake)
	}
}

// urpcRelay forwards urpc traffic between two sockets and records it; it
// is the relay of oracle/golden_urpc.go.
type urpcRelay struct {
	mu   sync.Mutex
	data []byte
	fds  int
}

func (r *urpcRelay) run(src, dst *unet.Socket) {
	buf := make([]byte, 1<<16)
	for {
		rd := src.Reader(true)
		rd.EnableFDs(128)
		n, err := rd.ReadVec([][]byte{buf})
		if err != nil {
			dst.Close()
			return
		}
		fds, err := rd.ExtractFDs()
		if err != nil {
			panic(err)
		}
		r.mu.Lock()
		r.data = append(r.data, buf[:n]...)
		r.fds += len(fds)
		r.mu.Unlock()
		wr := dst.Writer(true)
		if len(fds) > 0 {
			wr.PackFDs(fds...)
		}
		for off := 0; off < n; {
			m, err := wr.WriteVec([][]byte{buf[off:n]})
			if err != nil {
				panic(err)
			}
			wr.UnpackFDs()
			off += m
		}
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
}

func (r *urpcRelay) take() ([]byte, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, n := r.data, r.fds
	r.data, r.fds = nil, 0
	return b, n
}

func goferFlush(w *bufio.Writer, fake *gcsFake, up, down *urpcRelay, res string) {
	if b, n := up.take(); len(b) > 0 {
		fmt.Fprintf(w, "rpc up %s %d\n", hex.EncodeToString(b), n)
	}
	if b, n := down.take(); len(b) > 0 {
		fmt.Fprintf(w, "rpc down %s %d\n", hex.EncodeToString(b), n)
	}
	flushLog(w, fake)
	fmt.Fprintf(w, "res %s\n", res)
}

// waitLogged waits until a request line starting with prefix is logged.
func waitLogged(fake *gcsFake, prefix string) {
	for t := 0; t < 10000; t++ {
		fake.mu.Lock()
		for _, l := range fake.log {
			if strings.HasPrefix(l, prefix) {
				fake.mu.Unlock()
				return
			}
		}
		fake.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	panic("gcs: never logged " + prefix)
}

// waitNoParts waits until no temporary part objects remain.
func waitNoParts(fake *gcsFake) {
	for t := 0; t < 10000; t++ {
		parts := false
		for _, o := range fake.objects() {
			if strings.Contains(o, "_R_part_") {
				parts = true
			}
		}
		if !parts {
			return
		}
		time.Sleep(time.Millisecond)
	}
	panic("gcs: parts never deleted")
}

// stateipcErrText is the error text the client saw.
func stateipcErrText(err error) string {
	if err == nil {
		return "nil"
	}
	return hex.EncodeToString([]byte(err.Error()))
}

func memfd(size int, seed int) (int, []byte) {
	fd, err := memutil.CreateMemFD("gcs-golden", 0)
	must(err)
	must(unix.Ftruncate(fd, int64(size)))
	m, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	must(err)
	copy(m, pattern(seed, size))
	return fd, m
}

// goferScenarios runs the checkpoint gofer server stack of
// runsc/checkpointgofer/main.go (runGCS) with the stateipc client.
func goferScenarios(w *bufio.Writer, fake *gcsFake) {
	ctx := context.Background()
	scenario(w, fake, "gofer")
	fake.put("ck/pages_meta.img", pattern(3, 300))
	fs, err := gcs.NewFileServer(ctx, &gcs.FileServerOptions{
		AllowCheckpointReads:    true,
		AllowCheckpointWrites:   true,
		TokenSource:             oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
		Bucket:                  "bkt",
		ObjectPrefix:            "ck/",
		ParallelCompositeUpload: gcs.ParallelCompositeUploadSafe,
	})
	must(err)
	afs, err := stateipc.NewAsyncFileServer(fs)
	must(err)
	us := urpc.NewServer()
	us.Register(afs)
	cA, cB, err := unet.SocketPair(false)
	must(err)
	sA, sB, err := unet.SocketPair(false)
	must(err)
	us.StartHandling(sB)
	up, down := &urpcRelay{}, &urpcRelay{}
	go up.run(cB, sA)
	go down.run(sA, cB)
	c, err := stateipc.NewAsyncFileClient(urpc.NewClient(cA))
	must(err)
	// The server checks the bucket for parallel composite upload on its own.
	waitLogged(fake, "bucket ")

	_, err = c.OpenRead("other.img")
	goferFlush(w, fake, up, down, "openread-other "+errText(err))
	_, err = c.OpenRead("fscheckpoint.pb")
	goferFlush(w, fake, up, down, "openread-fs "+errText(err))

	// Write the state file through stateipc.
	aw, err := c.OpenWrite("checkpoint.img")
	must(err)
	goferFlush(w, fake, up, down, fmt.Sprintf("openwrite %d %d %d", aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel()))
	sfd, _ := memfd(4096, 7)
	src, err := aw.RegisterSourceFD(int32(sfd), 4096, nil)
	goferFlush(w, fake, up, down, "regsrc "+errText(err))
	aw.AddWrite(0, src, memmap.FileRange{Start: 0, End: 1000}, nil)
	cs := waitN(aw, 1)
	aw.AddWritev(1, 600, src, []memmap.FileRange{{Start: 2000, End: 2600}}, nil)
	cs = append(cs, waitN(aw, 1)...)
	goferFlush(w, fake, up, down, "writes "+completions(cs))
	err = aw.Finalize()
	goferFlush(w, fake, up, down, "finalize "+errText(err))
	err = aw.Close()
	goferFlush(w, fake, up, down, "wclose "+errText(err))

	// Two ranges exceed MaxRanges; the failed write leaves the upload
	// unfinished, so Close reports the canceled upload.
	aw, err = c.OpenWrite("pages_meta.img")
	must(err)
	src, err = aw.RegisterSourceFD(int32(sfd), 4096, nil)
	must(err)
	aw.AddWritev(0, 600, src, []memmap.FileRange{{Start: 2000, End: 2100}, {Start: 3000, End: 3500}}, nil)
	cs = waitN(aw, 1)
	goferFlush(w, fake, up, down, "writes-bad "+completions(cs))
	err = aw.Finalize()
	goferFlush(w, fake, up, down, "finalize-bad "+errText(err))
	err = aw.Close()
	goferFlush(w, fake, up, down, "wclose-bad "+stateipcErrText(err))

	// Read it back, plus the pages metadata file and a missing pages file.
	ar, err := c.OpenRead("checkpoint.img")
	must(err)
	goferFlush(w, fake, up, down, fmt.Sprintf("openread %d %d %d", ar.MaxReadBytes(), ar.MaxRanges(), ar.MaxParallel()))
	dfd, m := memfd(4096, 0)
	dst, err := ar.RegisterDestinationFD(int32(dfd), 4096, nil)
	goferFlush(w, fake, up, down, "regdst "+errText(err))
	ar.AddRead(0, 0, dst, memmap.FileRange{Start: 0, End: 1000}, nil)
	ar.AddReadv(1, 1000, 700, dst, []memmap.FileRange{{Start: 1000, End: 1300}, {Start: 2000, End: 2400}}, nil)
	cs = waitN(ar, 2)
	goferFlush(w, fake, up, down, "reads "+completions(cs))
	fmt.Fprintf(w, "res data %s\n", gcsCRC(m[:2400]))
	must(ar.Close())
	goferFlush(w, fake, up, down, "rclose")

	ar, err = c.OpenRead("pages_meta.img")
	must(err)
	dst, err = ar.RegisterDestinationFD(int32(dfd), 4096, nil)
	must(err)
	ar.AddRead(0, 100, dst, memmap.FileRange{Start: 0, End: 400}, nil)
	cs = waitN(ar, 1)
	goferFlush(w, fake, up, down, "meta "+completions(cs)+" "+gcsCRC(m[:200]))
	must(ar.Close())
	goferFlush(w, fake, up, down, "rclose")

	ar, err = c.OpenRead("pages.img")
	must(err)
	dst, err = ar.RegisterDestinationFD(int32(dfd), 4096, nil)
	must(err)
	ar.AddRead(0, 0, dst, memmap.FileRange{Start: 0, End: 4096}, nil)
	cs = waitN(ar, 1)
	goferFlush(w, fake, up, down, fmt.Sprintf("pages %d %d %d %s", ar.MaxReadBytes(), ar.MaxRanges(), ar.MaxParallel(), completions(cs)))
	must(ar.Close())
	goferFlush(w, fake, up, down, "rclose")

	// The pages file goes through parallel composite upload.
	aw, err = c.OpenWrite("pages.img")
	must(err)
	goferFlush(w, fake, up, down, fmt.Sprintf("openwrite-pages %d %d %d", aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel()))
	src, err = aw.RegisterSourceFD(int32(sfd), 4096, nil)
	must(err)
	aw.AddWrite(0, src, memmap.FileRange{Start: 0, End: 4096}, nil)
	aw.AddWritev(1, 300, src, []memmap.FileRange{{Start: 0, End: 100}, {Start: 1000, End: 1200}}, nil)
	cs = waitN(aw, 2)
	goferFlush(w, fake, up, down, "writes "+completions(cs))
	err = aw.Finalize()
	// Part deletions run on their own after the composition.
	waitNoParts(fake)
	goferFlush(w, fake, up, down, "finalize "+errText(err))
	must(aw.Close())
	goferFlush(w, fake, up, down, "wclose")
	flushObjects(w, fake)

	c.DecRef()
	us.Stop(0)
	goferFlush(w, fake, up, down, "stop")
	unix.Close(sfd)
	unix.Close(dfd)
}

// cliScenarios runs the real checkpoint gofer binary on command lines and
// options that fail before it serves.
func cliScenarios(w *bufio.Writer) {
	tmp, err := os.MkdirTemp("", "gcsgolden")
	must(err)
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "checkpointgofer")
	build := exec.Command("go", "build", "-o", bin, "z.gfire.dev/gvx/runsc/checkpointgofer")
	build.Stderr = os.Stderr
	build.WaitDelay = time.Minute
	must(build.Run())
	for _, tc := range []struct {
		name string
		args []string
		opts string
	}{
		{"no-mode", []string{"-sock-fd=3", "-gcs-opts-fd=4"}, `{"bucket":"b"}`},
		{"no-sock", []string{"-allow-checkpoint-reads", "-gcs-opts-fd=4"}, `{"bucket":"b"}`},
		{"no-opts", []string{"-allow-checkpoint-reads", "-sock-fd=3"}, `{"bucket":"b"}`},
		{"bad-json", []string{"-allow-checkpoint-reads", "-sock-fd=3", "-gcs-opts-fd=4"}, `{"bucket":`},
		{"bad-type", []string{"-allow-checkpoint-reads", "-sock-fd=3", "-gcs-opts-fd=4"}, `{"bucket":5}`},
		{"no-bucket", []string{"-allow-checkpoint-reads", "-sock-fd=3", "-gcs-opts-fd=4"}, `{"object_prefix":"x/"}`},
		{"bad-pcu", []string{"-allow-checkpoint-writes", "-sock-fd=3", "-gcs-opts-fd=4"}, `{"bucket":"b","parallel_composite_upload":"maybe"}`},
	} {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		must(err)
		pr, pw, err := os.Pipe()
		must(err)
		io.WriteString(pw, tc.opts)
		pw.Close()
		sock := os.NewFile(uintptr(fds[1]), "sock")
		args := append([]string{"--debug-log=", "checkpointgofer"}, tc.args...)
		cmd := exec.Command(bin, args...)
		cmd.ExtraFiles = []*os.File{sock, pr}
		cmd.Env = []string{"GVISOR_ENFORCE_RELEASE=TESTONLY_SKIP"}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		cmd.WaitDelay = time.Minute
		err = cmd.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			must(err)
		}
		sock.Close()
		pr.Close()
		unix.Close(fds[0])
		fmt.Fprintf(w, "== %s\n", tc.name)
		fmt.Fprintf(w, "res exit %d\n", code)
		for _, l := range strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n") {
			fmt.Fprintf(w, "err %s\n", l)
		}
	}
}
