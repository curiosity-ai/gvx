package main

// Golden data for pkg/sentry/fsimpl/lock: random sequences of lock, unlock,
// and test operations on one Locks, with the lock set dumped after each
// operation, plus ComputeRange cases.

import (
	"bufio"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/lock"
)

func init() { registerGolden("lock", goldenLock) }

// lockDump renders every segment of l as "start-end:W<uid>/<pid>" or
// "start-end:R<uid>/<pid>,<uid>/<pid>" with readers sorted by uid. It reads
// the unexported set through reflection.
func lockDump(l *lock.Locks) string {
	var parts []string
	f := reflect.ValueOf(l).Elem().FieldByName("locks")
	set := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(*lock.LockSet)
	if set == nil {
		return "empty"
	}
	for seg := set.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		start, end, v := seg.Start(), seg.End(), seg.Value()
		var s string
		if v.Writer != nil {
			s = fmt.Sprintf("W%d/%d", v.Writer, v.WriterInfo.PID)
		} else {
			var uids []int
			for k := range v.Readers {
				uids = append(uids, k.(int))
			}
			sort.Ints(uids)
			var rs []string
			for _, u := range uids {
				rs = append(rs, fmt.Sprintf("%d/%d", u, v.Readers[u].PID))
			}
			s = "R" + strings.Join(rs, ",")
		}
		parts = append(parts, fmt.Sprintf("%d-%d:%s", start, end, s))
	}
	if len(parts) == 0 {
		return "empty"
	}
	return strings.Join(parts, " ")
}

// lockReaderPIDs lists the PIDs of readers other than uid of the segment
// that starts at start.
func lockReaderPIDs(l *lock.Locks, start uint64, uid int) string {
	f := reflect.ValueOf(l).Elem().FieldByName("locks")
	set := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(*lock.LockSet)
	var pids []int
	for k, v := range set.FindSegment(start).Value().Readers {
		if k.(int) != uid {
			pids = append(pids, int(v.PID))
		}
	}
	sort.Ints(pids)
	var s []string
	for _, p := range pids {
		s = append(s, fmt.Sprint(p))
	}
	return strings.Join(s, ",")
}

func lockErr(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func goldenLock(dir string) error {
	ctx := context.Background()
	if err := createText(filepath.Join(dir, "ops.txt"), func(w *bufio.Writer) {
		// Points cluster on a few boundaries so that ranges overlap often.
		points := []uint64{0, 1, 5, 10, 16, 20, 31, 40, 64, 100, lock.LockEOF, math.MaxUint64}
		for seq := 0; seq < 40; seq++ {
			rng := rand.New(rand.NewSource(int64(seq) + 1))
			var l lock.Locks
			fmt.Fprintf(w, "seq %d\n", seq)
			for op := 0; op < 60; op++ {
				a := points[rng.Intn(len(points))]
				b := points[rng.Intn(len(points))]
				if a > b {
					a, b = b, a
				}
				r := lock.LockRange{Start: a, End: b}
				uid := rng.Intn(4)
				pid := int32(100 + uid*10 + rng.Intn(3))
				t := lock.LockType(rng.Intn(2))
				switch k := rng.Intn(10); {
				case k < 5:
					err := l.LockRegion(ctx, uid, pid, t, r, false)
					fmt.Fprintf(w, "lock %d %d %d %d %d => %s | %s\n", uid, pid, t, a, b, lockErr(err), lockDump(&l))
				case k < 8:
					l.UnlockRegion(uid, r)
					fmt.Fprintf(w, "unlock %d %d %d => ok | %s\n", uid, a, b, lockDump(&l))
				default:
					f := l.TestRegion(ctx, uid, t, r)
					// A read-lock conflict names one of several readers, chosen
					// in map order; list every reader of that segment.
					// Go picks the reader in map order, so record the lowest
					// acceptable PID to keep the file stable.
					alt := ""
					if f.Type == linux.F_RDLCK {
						alt = " alt " + lockReaderPIDs(&l, uint64(f.Start), uid)
						first, _, _ := strings.Cut(alt[len(" alt "):], ",")
						pid, _ := strconv.Atoi(first)
						f.PID = int32(pid)
					}
					fmt.Fprintf(w, "test %d %d %d %d => %d %d %d %d%s | %s\n", uid, t, a, b, f.Type, f.PID, f.Start, f.Len, alt, lockDump(&l))
				}
			}
		}
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "compute_range.txt"), func(w *bufio.Writer) {
		vals := []int64{0, 1, -1, 5, -5, 10, -10, 100, math.MaxInt64, math.MinInt64, math.MaxInt64 - 3, math.MinInt64 + 3}
		for _, s := range vals {
			for _, n := range vals {
				for _, o := range []int64{0, 7, -7, math.MaxInt64} {
					r, err := lock.ComputeRange(s, n, o)
					if err != nil {
						fmt.Fprintf(w, "%d %d %d => %s\n", s, n, o, err.Error())
					} else {
						fmt.Fprintf(w, "%d %d %d => %d %d\n", s, n, o, r.Start, r.End)
					}
				}
			}
		}
	})
}
