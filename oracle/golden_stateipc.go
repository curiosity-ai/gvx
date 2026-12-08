package main

// Golden data for pkg/sentry/state/stateipc.
//
// client.txt runs the real AsyncFileClient against the real AsyncFileServer
// with a recording AsyncFileServerImpl (stateipcImpl). server.txt drives the
// real server with hand-built Flipcall datagrams, so the C# server's replies
// can be compared byte for byte. Lines:
//
//	rpc <up|down> <hex message> <fds>     urpc traffic through a relay
//	impl <text>                           calls the server made on the impl
//	res <text>                            results the client saw
//	req <hex datagram>                    a datagram sent to the server
//	resp <hex datagram>                   the server's reply
//	data <hex>                            client file contents

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/flipcall"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/state/stateipc"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

func init() {
	registerGolden("stateipc", goldenStateipc)
}

// stateipcLog collects impl calls across server goroutines.
type stateipcLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *stateipcLog) add(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
}

// waitFor waits until a logged line starts with prefix. The server records
// some closes on its own goroutine after it has replied, so a flush that
// does not wait would print them before or after the reply by chance.
func (l *stateipcLog) waitFor(prefix string) {
	for t := 0; t < 10000; t++ {
		l.mu.Lock()
		for _, s := range l.lines {
			if strings.HasPrefix(s, prefix) {
				l.mu.Unlock()
				return
			}
		}
		l.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	panic("stateipc: server never logged " + prefix)
}

func (l *stateipcLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.lines
	l.lines = nil
	return out
}

// stateipcImpl is the recording AsyncFileServerImpl; the C# twin is in
// tests/Gvx.Tests/StateipcGoldenTests.cs.
type stateipcImpl struct{ log *stateipcLog }

func (i *stateipcImpl) Destroy() { i.log.add("destroy") }

func (i *stateipcImpl) OpenRead(path string) (stateio.AsyncReader, error) {
	i.log.add("openread %s", path)
	if path == "missing" {
		return nil, fmt.Errorf("no such file: %s", path)
	}
	return &stateipcReader{IOReader: stateio.NewIOReader(stateipcReaderAt{}, 64, 3, 4), log: i.log}, nil
}

func (i *stateipcImpl) OpenWrite(path string) (stateio.AsyncWriter, error) {
	i.log.add("openwrite %s", path)
	sink := &stateipcSink{}
	return &stateipcWriter{IOWriter: stateio.NewIOWriter(sink, 64, 3, 2), log: i.log, sink: sink}, nil
}

func stateipcSettings(s []stateio.ClientFileRangeSetting) string {
	var parts []string
	for _, x := range s {
		parts = append(parts, fmt.Sprintf("%d-%d:%d", x.Start, x.End, x.Property))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func stateipcRanges(frs []memmap.FileRange) string {
	var parts []string
	for _, fr := range frs {
		parts = append(parts, fmt.Sprintf("%d-%d", fr.Start, fr.End))
	}
	return strings.Join(parts, ",")
}

// stateipcReaderAt fills reads with the pattern (off+i)&0xff. A read at 666
// stops halfway with EOF; a read at 777 fails with EIO.
type stateipcReaderAt struct{}

func (stateipcReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == 777 {
		return 0, unix.EIO
	}
	n := len(p)
	if off == 666 {
		n /= 2
	}
	for i := 0; i < n; i++ {
		p[i] = byte(off + int64(i))
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// stateipcReader wraps a real stateio.IOReader. Its workers run in parallel,
// so Wait sorts the completions it adds by ID.
type stateipcReader struct {
	*stateio.IOReader
	log  *stateipcLog
	nreg int
}

func (r *stateipcReader) Close() error {
	r.log.add("rclose")
	return r.IOReader.Close()
}

func (r *stateipcReader) RegisterDestinationFD(fd int32, size uint64, settings []stateio.ClientFileRangeSetting) (stateio.DestinationFile, error) {
	r.nreg++
	r.log.add("regdst %d %d %s", r.nreg, size, stateipcSettings(settings))
	if size == 13 {
		return nil, unix.ENOSPC
	}
	return r.nreg, nil
}

func (r *stateipcReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	r.log.add("rwait %d %d", len(cs), minCompletions)
	if minCompletions == 99 {
		return cs, unix.EAGAIN
	}
	start := len(cs)
	cs, err := r.IOReader.Wait(cs, minCompletions)
	tail := cs[start:]
	sort.Slice(tail, func(i, j int) bool { return tail[i].ID < tail[j].ID })
	return cs, err
}

// stateipcSink records what the writer writes.
type stateipcSink struct{ data []byte }

func (s *stateipcSink) Write(p []byte) (int, error) {
	s.data = append(s.data, p...)
	return len(p), nil
}

// stateipcWriter wraps a real stateio.IOWriter, which writes in order.
type stateipcWriter struct {
	*stateio.IOWriter
	log  *stateipcLog
	sink *stateipcSink
	nreg int
}

func (w *stateipcWriter) Close() error {
	w.log.add("wclose %s", hex.EncodeToString(w.sink.data))
	return w.IOWriter.Close()
}

func (w *stateipcWriter) Reserve(n uint64) { w.log.add("reserve %d", n) }

func (w *stateipcWriter) Finalize() error {
	w.log.add("finalize")
	return w.IOWriter.Finalize()
}

func (w *stateipcWriter) RegisterSourceFD(fd int32, size uint64, settings []stateio.ClientFileRangeSetting) (stateio.SourceFile, error) {
	w.nreg++
	w.log.add("regsrc %d %d %s", w.nreg, size, stateipcSettings(settings))
	return w.nreg * 10, nil
}

func (w *stateipcWriter) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	w.log.add("wwait %d %d", len(cs), minCompletions)
	return w.IOWriter.Wait(cs, minCompletions)
}

// stateipcMemfd returns a memfd of size bytes holding the pattern i*3.
func stateipcMemfd(size int) (int, []byte) {
	fd, err := memutil.CreateMemFD("stateipc-golden", 0)
	if err != nil {
		panic(err)
	}
	if err := unix.Ftruncate(fd, int64(size)); err != nil {
		panic(err)
	}
	m, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		panic(err)
	}
	for i := range m {
		m[i] = byte(i * 3)
	}
	return fd, m
}

func stateipcErr(err error) string {
	if err == nil {
		return "nil"
	}
	return hex.EncodeToString([]byte(err.Error()))
}

func stateipcCompletions(cs []stateio.Completion) string {
	var parts []string
	for _, c := range cs {
		e := "nil"
		var errno unix.Errno
		switch {
		case c.Err == nil:
		case errors.Is(c.Err, io.EOF):
			e = "EOF"
		case errors.As(c.Err, &errno):
			e = fmt.Sprint(int(errno))
		default:
			e = "other"
		}
		parts = append(parts, fmt.Sprintf("%d/%d/%s", c.ID, c.N, e))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

// stateipcServe starts a real AsyncFileServer behind a recording relay and
// returns the client side.
func stateipcServe(log *stateipcLog) (*unet.Socket, *urpc.Server, *urpcRelay, *urpcRelay) {
	srv, err := stateipc.NewAsyncFileServer(&stateipcImpl{log: log})
	if err != nil {
		panic(err)
	}
	us := urpc.NewServer()
	us.Register(srv)
	cA, cB, err := unet.SocketPair(false)
	if err != nil {
		panic(err)
	}
	sA, sB, err := unet.SocketPair(false)
	if err != nil {
		panic(err)
	}
	us.StartHandling(sB)
	up, down := &urpcRelay{}, &urpcRelay{}
	go up.run(cB, sA)
	go down.run(sA, cB)
	return cA, us, up, down
}

func goldenStateipc(dir string) error {
	if err := createText(filepath.Join(dir, "client.txt"), stateipcClient); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "server.txt"), stateipcServer)
}

func stateipcFlush(w *bufio.Writer, log *stateipcLog, up, down *urpcRelay, res string) {
	if b, n := up.take(); len(b) > 0 {
		fmt.Fprintf(w, "rpc up %s %d\n", hex.EncodeToString(b), n)
	}
	if b, n := down.take(); len(b) > 0 {
		fmt.Fprintf(w, "rpc down %s %d\n", hex.EncodeToString(b), n)
	}
	for _, l := range log.take() {
		fmt.Fprintf(w, "impl %s\n", l)
	}
	fmt.Fprintf(w, "res %s\n", res)
}

func stateipcClient(w *bufio.Writer) {
	log := &stateipcLog{}
	sock, us, up, down := stateipcServe(log)
	c, err := stateipc.NewAsyncFileClient(urpc.NewClient(sock))
	if err != nil {
		panic(err)
	}
	_, err = c.OpenRead("missing")
	stateipcFlush(w, log, up, down, "openread-missing "+stateipcErr(err))

	ar, err := c.OpenRead("pages")
	if err != nil {
		panic(err)
	}
	stateipcFlush(w, log, up, down, fmt.Sprintf("openread %d %d %d", ar.MaxReadBytes(), ar.MaxRanges(), ar.MaxParallel()))
	fd, m := stateipcMemfd(256)
	dst, err := ar.RegisterDestinationFD(int32(fd), 256, []stateio.ClientFileRangeSetting{{FileRange: memmap.FileRange{Start: 0, End: 128}, Property: stateio.PropertyNoHugepage}})
	stateipcFlush(w, log, up, down, "regdst "+stateipcErr(err))
	_, err = ar.RegisterDestinationFD(int32(fd), 256, []stateio.ClientFileRangeSetting{{FileRange: memmap.FileRange{Start: 0, End: 512}, Property: stateio.PropertyHugepage}})
	stateipcFlush(w, log, up, down, "regdst-bad "+stateipcErr(err))
	_, err = ar.RegisterDestinationFD(int32(fd), 13, nil)
	stateipcFlush(w, log, up, down, "regdst-nospc "+stateipcErr(err))

	ar.AddRead(0, 10, dst, memmap.FileRange{Start: 0, End: 16}, nil)
	ar.AddReadv(1, 666, 20, dst, []memmap.FileRange{{Start: 32, End: 40}, {Start: 64, End: 76}}, nil)
	cs, err := ar.Wait(nil, 2)
	stateipcFlush(w, log, up, down, "wait "+stateipcCompletions(cs)+" "+stateipcErr(err))
	fmt.Fprintf(w, "data %s\n", hex.EncodeToString(m))

	// Invalid submissions: each gets an EINVAL completion from the server.
	ar.AddRead(2, 0, dst, memmap.FileRange{Start: 0, End: 0}, nil)
	ar.AddReadv(3, 0, 0, dst, nil, nil)
	ar.AddRead(0, 0, dst, memmap.FileRange{Start: 250, End: 260}, nil)
	ar.AddRead(1, 777, dst, memmap.FileRange{Start: 100, End: 170}, nil)
	cs, err = ar.Wait(nil, 0)
	stateipcFlush(w, log, up, down, "wait-bad "+stateipcCompletions(cs)+" "+stateipcErr(err))
	ar.AddRead(0, 777, dst, memmap.FileRange{Start: 100, End: 110}, nil)
	ar.AddReadv(1, 5, 0, dst, []memmap.FileRange{{Start: 0, End: 30}, {Start: 40, End: 80}}, nil)
	ar.AddReadv(2, 300, 0, dst, []memmap.FileRange{{Start: 200, End: 210}, {Start: 220, End: 230}, {Start: 240, End: 256}}, nil)
	cs, err = ar.Wait(nil, 3)
	stateipcFlush(w, log, up, down, "wait-mixed "+stateipcCompletions(cs)+" "+stateipcErr(err))
	fmt.Fprintf(w, "data %s\n", hex.EncodeToString(m))
	err = ar.Close()
	stateipcFlush(w, log, up, down, "rclose "+stateipcErr(err))

	aw, err := c.OpenWrite("out")
	if err != nil {
		panic(err)
	}
	stateipcFlush(w, log, up, down, fmt.Sprintf("openwrite %d %d %d", aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel()))
	sfd, _ := stateipcMemfd(64)
	src, err := aw.RegisterSourceFD(int32(sfd), 64, nil)
	stateipcFlush(w, log, up, down, "regsrc "+stateipcErr(err))
	aw.Reserve(1000)
	aw.AddWrite(0, src, memmap.FileRange{Start: 4, End: 12}, nil)
	aw.AddWritev(1, 6, src, []memmap.FileRange{{Start: 0, End: 2}, {Start: 60, End: 64}}, nil)
	cs, err = aw.Wait(nil, 2)
	stateipcFlush(w, log, up, down, "wwait "+stateipcCompletions(cs)+" "+stateipcErr(err))
	aw.Reserve(10)
	cs, err = aw.Wait(nil, 0)
	stateipcFlush(w, log, up, down, "wwait-reserve "+stateipcCompletions(cs)+" "+stateipcErr(err))
	err = aw.Finalize()
	// Finalize makes the server close its file after replying.
	log.waitFor("wclose")
	stateipcFlush(w, log, up, down, "finalize "+stateipcErr(err))
	err = aw.Close()
	stateipcFlush(w, log, up, down, "wclose "+stateipcErr(err))
	c.DecRef()
	us.Stop(0)
	stateipcFlush(w, log, up, down, "stop")
	unix.Close(fd)
	unix.Close(sfd)
}

// stateipcRaw is a hand-driven client: urpc calls plus a raw Flipcall endpoint.
type stateipcRaw struct {
	uc *urpc.Client
	ep flipcall.Endpoint
}

func (r *stateipcRaw) open(path string, mode int) (stateipc.OpenResponse, error) {
	var resp stateipc.OpenResponse
	if err := r.uc.Call("AsyncFileServer.Open", &stateipc.OpenRequest{Path: path, Mode: mode}, &resp); err != nil {
		return resp, err
	}
	f := resp.FilePayload.Files[0]
	if err := r.ep.Init(flipcall.ClientSide, flipcall.PacketWindowDescriptor{FD: int(f.Fd()), Offset: resp.PacketWindowOffset, Length: resp.PacketWindowLength}); err != nil {
		panic(err)
	}
	f.Close()
	if err := r.ep.Connect(); err != nil {
		panic(err)
	}
	return resp, nil
}

func (r *stateipcRaw) register(handle uint32, size uint64) uint32 {
	fd, _ := stateipcMemfd(int(size))
	var resp stateipc.RegisterClientFileResponse
	req := stateipc.RegisterClientFileRequest{Handle: handle, FilePayload: urpc.FilePayload{Files: []*os.File{os.NewFile(uintptr(fd), "stateipc-golden")}}, Size: size, Writable: true}
	if err := r.uc.Call("AsyncFileServer.RegisterClientFile", &req, &resp); err != nil {
		panic(err)
	}
	req.FilePayload.Files[0].Close()
	return resp.Handle
}

// send writes req to the datagram, sends it with numSub submissions, and
// writes the request and reply lines.
//
// A terminal datagram makes the server file close its reader or writer
// after replying; send waits for that so the log is complete.
func (r *stateipcRaw) send(w *bufio.Writer, log *stateipcLog, req []byte, numSub uint32, terminal bool) {
	if _, err := r.ep.NewWriter().Write(req); err != nil {
		panic(err)
	}
	n, err := r.ep.SendRecv(numSub)
	if terminal {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			log.mu.Lock()
			done := false
			for _, l := range log.lines {
				if strings.HasPrefix(l, "rclose") || strings.HasPrefix(l, "wclose") {
					done = true
				}
			}
			log.mu.Unlock()
			if done {
				break
			}
		}
	}
	fmt.Fprintf(w, "req %d %s\n", numSub, hex.EncodeToString(req))
	for _, l := range log.take() {
		fmt.Fprintf(w, "impl %s\n", l)
	}
	if err != nil {
		fmt.Fprintf(w, "resp err %s\n", stateipcErr(err))
		return
	}
	resp := make([]byte, 8+12*int(n))
	if m, err := r.ep.NewReader(uint32(len(resp))).Read(resp); m != len(resp) {
		panic(err)
	}
	fmt.Fprintf(w, "resp %d %s\n", n, hex.EncodeToString(resp))
}

func stateipcLE(vals ...any) []byte {
	var b []byte
	for _, v := range vals {
		switch x := v.(type) {
		case uint32:
			b = append(b, byte(x), byte(x>>8), byte(x>>16), byte(x>>24))
		case uint64:
			for i := 0; i < 8; i++ {
				b = append(b, byte(x>>(8*i)))
			}
		default:
			panic(fmt.Sprintf("%T", v))
		}
	}
	return b
}

func stateipcServer(w *bufio.Writer) {
	log := &stateipcLog{}
	sock, us, up, down := stateipcServe(log)
	r := &stateipcRaw{uc: urpc.NewClient(sock)}
	resp, err := r.open("pages", 1)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "open %d %d %d %d %d\n", resp.Handle, resp.MaxIOBytes, resp.MaxRanges, resp.MaxParallel, resp.PacketWindowLength)
	h := r.register(resp.Handle, 128)
	up.take()
	down.take()
	log.take()
	rd := func(min uint32) []byte { return stateipcLE(min, uint32(0)) }
	sub := func(id uint32, off uint64, dst, n uint32) []byte { return stateipcLE(id, uint32(0), off, dst, n) }
	fr := func(s, e uint64) []byte { return stateipcLE(s, e) }
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	r.send(w, log, cat(rd(1), sub(0, 5, h, 1), fr(0, 8)), 1, false)
	r.send(w, log, cat(rd(0), sub(3, 0, h, 1), fr(0, 0), sub(1, 0, 9, 1), fr(0, 8), sub(2, 0, h, 0), sub(3, 0, h, 4)), 4, false)
	r.send(w, log, cat(rd(0), sub(0, 0, h, 1), fr(120, 130), sub(1, 0, h, 1), fr(0, 70), sub(2, 0, h, 1), fr(9, 9)), 3, false)
	r.send(w, log, cat(rd(2), sub(0, 1, h, 2), fr(0, 10), fr(20, 30), sub(0, 2, h, 1), fr(0, 1)), 2, false)
	r.send(w, log, cat(rd(0), sub(1, 0, h, 2), fr(0, 40), fr(40, 70), sub(2, 0, h, 2), fr(0, 10), fr(5, 2)), 2, false)
	r.send(w, log, cat(rd(99), sub(1, 3, h, 1), fr(1, 2)), 1, true)
	r.ep.Destroy()

	r3 := &stateipcRaw{uc: r.uc}
	if _, err := r3.open("pages2", 1); err != nil {
		panic(err)
	}
	r3.send(w, log, rd(0), 5, true)
	r3.ep.Destroy()

	r2 := &stateipcRaw{uc: r.uc}
	resp, err = r2.open("out", 2)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "open %d %d %d %d %d\n", resp.Handle, resp.MaxIOBytes, resp.MaxRanges, resp.MaxParallel, resp.PacketWindowLength)
	sh := r2.register(resp.Handle, 64)
	log.take()
	wr := func(min, fin uint32, res uint64) []byte { return stateipcLE(min, fin, res) }
	wsub := func(id, src, n uint32) []byte { return stateipcLE(id, src, n, uint32(0)) }
	r2.send(w, log, cat(wr(1, 0, 500), wsub(0, sh, 1), fr(8, 16)), 1, false)
	r2.send(w, log, cat(wr(2, 0, 100), wsub(1, sh, 2), fr(0, 4), fr(60, 64), wsub(0, 99, 1), fr(0, 1)), 2, false)
	r2.send(w, log, cat(wr(0, 1, 0)), 0, true)
	r2.ep.Destroy()
	var cr stateipc.CloseResponse
	err = r.uc.Call("AsyncFileServer.Close", &stateipc.CloseRequest{Handle: 42}, &cr)
	fmt.Fprintf(w, "close-bad %s\n", stateipcErr(err))
	err = r.uc.Call("AsyncFileServer.Close", &stateipc.CloseRequest{Handle: 2}, &cr)
	fmt.Fprintf(w, "close %s\n", stateipcErr(err))
	for _, l := range log.take() {
		fmt.Fprintf(w, "impl %s\n", l)
	}
	r.uc.Close()
	us.Stop(0)
	for _, l := range log.take() {
		fmt.Fprintf(w, "impl %s\n", l)
	}
}
