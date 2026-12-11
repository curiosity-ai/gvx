package main

// Golden data for pkg/aio: batches of reads and writes on a temporary file
// through GoQueue, the serial GoQueue, and LinuxQueue. Requests in a batch
// touch disjoint file slots and buffer slots, so worker order does not
// change the outcome. Every input the driver draws is printed.
//
//	new <kind> <cap> <err>
//	req <id> <op> <slot> <fileoff> <bufoff> <lens>
//	wait <min> <err> <id>:<result>,...      completions sorted by ID
//	state <buffer sha256> <file size>:<file sha256>
//	cerr <result> <errno or nil>             Completion.Err

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/aio"
)

func init() { registerGolden("aio", goldenAio) }

const (
	aioSlot  = 4096
	aioSlots = 18 // the file starts with 16 slots
)

func aioErr(err error) string {
	var e syscall.Errno
	switch {
	case err == nil:
		return "nil"
	case errors.As(err, &e):
		return fmt.Sprint(int(e))
	default:
		return "other:" + strings.ReplaceAll(err.Error(), " ", "_")
	}
}

func goldenAio(dir string) error {
	tmp, err := os.MkdirTemp("", "gvx-aio-golden-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	name := filepath.Join(tmp, "data")
	init := make([]byte, 16*aioSlot)
	for i := range init {
		init[i] = byte(i*17 + 3)
	}
	if err := os.WriteFile(name, init, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fd := int32(f.Fd())
	r := rand.New(rand.NewPCG(51, 52))
	buf := make([]byte, aioSlots*aioSlot)
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		state := func() {
			content, err := os.ReadFile(name)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "state %x %d:%x\n", sha256.Sum256(buf), len(content), sha256.Sum256(content))
		}
		for _, kind := range []string{"go", "serial", "linux"} {
			for round := 0; round < 3; round++ {
				capacity := 1 + r.IntN(8)
				var q aio.Queue
				var err error
				switch kind {
				case "go":
					q = aio.NewGoQueue(capacity)
				case "serial":
					q = aio.NewSerialGoQueue(capacity)
				case "linux":
					q, err = aio.NewLinuxQueue(capacity)
				}
				fmt.Fprintf(w, "new %s %d %s\n", kind, capacity, aioErr(err))
				if err != nil {
					continue
				}
				fmt.Fprintf(w, "cap %d\n", q.Cap())
				var cs []aio.Completion
				id := uint64(round * 1000)
				for batch := 0; batch < 6; batch++ {
					k := 1 + r.IntN(q.Cap())
					slots := r.Perm(aioSlots)[:k]
					for i := 0; i < k; i++ {
						op := []string{"r", "w", "rv", "wv"}[r.IntN(4)]
						slot := slots[i]
						fileOff := int64(slot*aioSlot + r.IntN(512))
						bufOff := i*aioSlot + r.IntN(512)
						nv := 1
						if op == "rv" || op == "wv" {
							nv = 1 + r.IntN(3)
						}
						var lens []string
						// aio.Readv takes []unix.Iovec from an internal package, so
						// build the slice through reflection.
						iovType := reflect.TypeOf(aio.Readv).In(4)
						iovs := reflect.MakeSlice(iovType, 0, nv)
						p := bufOff
						for v := 0; v < nv; v++ {
							n := r.IntN(1100)
							lens = append(lens, fmt.Sprint(n))
							iov := reflect.New(iovType.Elem()).Elem()
							iov.FieldByName("Len").SetUint(uint64(n))
							if n > 0 {
								iov.FieldByName("Base").Set(reflect.ValueOf(&buf[p]))
							}
							iovs = reflect.Append(iovs, iov)
							p += n
						}
						if op == "w" || op == "wv" {
							for j := bufOff; j < p; j++ {
								buf[j] = byte(int(id) + j*5)
							}
						}
						fmt.Fprintf(w, "req %d %s %d %d %d %s\n", id, op, slot, fileOff, bufOff, strings.Join(lens, ","))
						n := int(iovs.Index(0).FieldByName("Len").Uint())
						switch op {
						case "r":
							aio.Read(q, id, fd, fileOff, buf[bufOff:bufOff+n])
						case "w":
							aio.Write(q, id, fd, fileOff, buf[bufOff:bufOff+n])
						case "rv", "wv":
							fn := aio.Readv
							if op == "wv" {
								fn = aio.Writev
							}
							reflect.ValueOf(fn).Call([]reflect.Value{reflect.ValueOf(q), reflect.ValueOf(id), reflect.ValueOf(fd), reflect.ValueOf(fileOff), iovs})
						}
						id++
					}
					var err error
					cs, err = q.Wait(cs[:0], k)
					sort.Slice(cs, func(i, j int) bool { return cs[i].ID < cs[j].ID })
					var parts []string
					for _, c := range cs {
						parts = append(parts, fmt.Sprintf("%d:%d", c.ID, c.Result))
					}
					fmt.Fprintf(w, "wait %d %s %s\n", k, aioErr(err), strings.Join(parts, ","))
					state()
				}
				// A request on a closed descriptor.
				aio.Read(q, 999, -1, 0, buf[:8])
				cs, err = q.Wait(cs[:0], 1)
				var parts []string
				for _, c := range cs {
					parts = append(parts, fmt.Sprintf("%d:%d", c.ID, c.Result))
				}
				fmt.Fprintf(w, "badfd %s %s\n", aioErr(err), strings.Join(parts, ","))
				q.Destroy()
			}
		}
		for _, c := range []uint64{0, math.MaxUint32 + 1} {
			q, err := aio.NewLinuxQueue(int(c))
			fmt.Fprintf(w, "newlinux %d %s\n", c, aioErr(err))
			if err == nil {
				q.Destroy()
			}
		}
		for _, res := range []int64{0, 5, -1, -9, -22, -4095} {
			fmt.Fprintf(w, "cerr %d %s\n", res, aioErr(aio.Completion{ID: 1, Result: res}.Err()))
		}
	})
}
