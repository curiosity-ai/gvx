//go:build ignore

// This file is not part of the oracle build. oracle/golden_syncfutex.go runs
// it with the waiter bookkeeping of .references/pkg/sync/futex_windows.go
// (see runOSShadow), on Linux, with the WaitOnAddress calls dropped.
//
// It drives futexRegister, futexUnregister, futexClaimWake, and
// futexIssueWake on four words with a seeded script and prints every input
// and result, so the C# replay needs no random source.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	stdsync "sync"
)

// Mutex stands in for z.gfire.dev/gvx/pkg/sync.Mutex, which lives in files
// the shadow does not copy.
type Mutex = stdsync.Mutex

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	words := []*uint32{new(uint32), new(uint32), new(uint32), new(uint32)}
	state := func(i int) string {
		s := &futexWaiters[futexShard(words[i])]
		word := s.words[words[i]]
		if word == nil {
			return "-"
		}
		return fmt.Sprintf("%d/%d", word.waiters, word.wakes)
	}
	counts := []int{1, 2, 3, 5, int(^uint(0) >> 1)}
	r := rand.New(rand.NewPCG(7, 11))
	for step := 0; step < 600; step++ {
		i := r.IntN(len(words))
		switch r.IntN(4) {
		case 0:
			futexRegister(words[i])
			fmt.Fprintf(w, "reg %d %s\n", i, state(i))
		case 1:
			futexUnregister(words[i])
			fmt.Fprintf(w, "unreg %d %s\n", i, state(i))
		case 2:
			ok := futexClaimWake(words[i])
			fmt.Fprintf(w, "claim %d %t %s\n", i, ok, state(i))
		case 3:
			c := counts[r.IntN(len(counts))]
			n := futexIssueWake(words[i], c)
			fmt.Fprintf(w, "issue %d %d %d %s\n", i, c, n, state(i))
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
