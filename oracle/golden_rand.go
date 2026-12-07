package main

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"

	gvxrand "z.gfire.dev/gvx/pkg/rand"
)

func init() { registerGolden("rand", goldenRand) }

// randPanic runs f and returns its panic message, or "-" without a panic.
func randPanic(f func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	f()
	return "-"
}

// goldenRand replays the deterministic parts of pkg/rand over a fixed byte
// stream (stream.bin). An RNG reads the stream through a bytes.Reader;
// ops.txt lists each call and its result:
//
//	u16 <v> | u32 <v> | u64 <v> | i63 <v> | i63n <n> <v>
//	panic <op> <message>          the call panicked
//	uuid <string>                 UUID() with rand.Reader on the stream
func goldenRand(dir string) error {
	stream := patternBytes(8192, 91)
	// Bias some 8-byte words high so Int63n retries its rejection loop.
	for i := 1024; i < 1024+512; i++ {
		stream[i] |= 0xc0
	}
	if err := os.WriteFile(filepath.Join(dir, "stream.bin"), stream, 0o644); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(91, 92))
	ns := []int64{1, 2, 3, 7, 10, 1 << 32, 1000000007, 1<<62 + 1, 1<<62 + 12345, 1 << 62, 1<<63 - 1}
	return createText(filepath.Join(dir, "ops.txt"), func(w *bufio.Writer) {
		rng := gvxrand.RNGFrom(bytes.NewReader(stream[:7000]))
		for i := 0; i < 900; i++ {
			switch r.IntN(5) {
			case 0:
				fmt.Fprintf(w, "u16 %d\n", rng.Uint16())
			case 1:
				fmt.Fprintf(w, "u32 %d\n", rng.Uint32())
			case 2:
				fmt.Fprintf(w, "u64 %d\n", rng.Uint64())
			case 3:
				fmt.Fprintf(w, "i63 %d\n", rng.Int63())
			default:
				n := ns[r.IntN(len(ns))]
				fmt.Fprintf(w, "i63n %d %d\n", n, rng.Int63n(n))
			}
		}
		fmt.Fprintf(w, "panic i63n0 %s\n", randPanic(func() { rng.Int63n(0) }))
		fmt.Fprintf(w, "panic i63n-5 %s\n", randPanic(func() { rng.Int63n(-5) }))
		// Drain the stream; the next read fails with io.EOF.
		for {
			if msg := randPanic(func() { rng.Uint64() }); msg != "-" {
				fmt.Fprintf(w, "panic u64 %s\n", msg)
				break
			}
		}

		saved := gvxrand.Reader
		defer func() { gvxrand.Reader = saved }()
		gvxrand.Reader = bytes.NewReader(stream[7000:])
		for i := 0; i < 20; i++ {
			fmt.Fprintf(w, "uuid %s\n", gvxrand.UUID())
		}
	})
}
