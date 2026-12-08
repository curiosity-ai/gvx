package main

// Go side of the stateipc comparison. The C# twin lives in
// bench/Gvx.Benchmarks/StateipcBench.cs under the same name.

import (
	"io"
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/state/stateipc"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

// stateipcBenchReader completes each read at once without copying. AddReadv
// comes from the embedded IOReader and is not used.
type stateipcBenchReader struct {
	*stateio.IOReader
	pending []stateio.Completion
}

func (r *stateipcBenchReader) RegisterDestinationFD(int32, uint64, []stateio.ClientFileRangeSetting) (stateio.DestinationFile, error) {
	return nil, nil
}

func (r *stateipcBenchReader) AddRead(id int, off int64, _ stateio.DestinationFile, _ memmap.FileRange, dstMap []byte) {
	r.pending = append(r.pending, stateio.Completion{ID: id, N: uint64(len(dstMap))})
}

func (r *stateipcBenchReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	cs = append(cs, r.pending...)
	r.pending = r.pending[:0]
	return cs, nil
}

type stateipcBenchImpl struct{}

func (stateipcBenchImpl) Destroy() {}

func (stateipcBenchImpl) OpenRead(string) (stateio.AsyncReader, error) {
	return &stateipcBenchReader{IOReader: stateio.NewIOReader(stateipcReaderAt{}, 1<<20, 4, 4)}, nil
}

func (stateipcBenchImpl) OpenWrite(string) (stateio.AsyncWriter, error) { panic("unused") }

// BenchmarkStateipcReadRoundTrip submits one 4 KiB read and waits for its
// completion through the Flipcall connection.
func BenchmarkStateipcReadRoundTrip(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	srv, err := stateipc.NewAsyncFileServer(stateipcBenchImpl{})
	if err != nil {
		b.Fatal(err)
	}
	us := urpc.NewServer()
	us.Register(srv)
	cA, sB, err := unet.SocketPair(false)
	if err != nil {
		b.Fatal(err)
	}
	us.StartHandling(sB)
	c, err := stateipc.NewAsyncFileClient(urpc.NewClient(cA))
	if err != nil {
		b.Fatal(err)
	}
	ar, err := c.OpenRead("bench")
	if err != nil {
		b.Fatal(err)
	}
	fd, _ := stateipcMemfd(1 << 16)
	defer unix.Close(fd)
	dst, err := ar.RegisterDestinationFD(int32(fd), 1<<16, nil)
	if err != nil {
		b.Fatal(err)
	}
	cs := make([]stateio.Completion, 0, 4)
	off := int64(0)
	for b.Loop() {
		ar.AddRead(0, off, dst, memmap.FileRange{Start: 0, End: 4096}, nil)
		cs, err = ar.Wait(cs[:0], 1)
		if err != nil || len(cs) != 1 {
			b.Fatal(err)
		}
		off += 4096
		sink += cs[0].N
	}
	b.StopTimer()
	ar.Close()
	c.DecRef()
	us.Stop(0)
}
