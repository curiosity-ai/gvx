package main

// Golden data for pkg/atomicbitops, pkg/sync, and pkg/sleep. Every sequence
// runs on one goroutine, so the results are deterministic. Operations that
// would block are skipped; the C# tests cover blocking with threads.

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/sleep"
	"z.gfire.dev/gvx/pkg/sync"
)

func init() {
	registerGolden("atomicbitops", goldenAtomicbitops)
	registerGolden("sync", goldenSync)
	registerGolden("sleep", goldenSleep)
}

// catch runs f and returns "panic <message>" if it panics, or ok otherwise.
func catch(ok string, f func()) (ret string) {
	defer func() {
		if r := recover(); r != nil {
			ret = "panic " + fmt.Sprint(r)
		}
	}()
	f()
	return ok
}

// goldenAtomicbitops writes vectors.txt. Each line is
//
//	<kind> <op> <a> <b> <ret> <state>
//
// kind is i32, u32, i64, u64, bool, or f64. "-" marks an unused field. f64
// values are IEEE bit patterns in hex. state is RacyLoad after the op. A "new"
// op starts a fresh value from From<Kind>(a).
func goldenAtomicbitops(dir string) error {
	r := rand.New(rand.NewPCG(21, 22))
	e32 := []uint32{0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff, 0x55555555, 0xaaaaaaaa}
	e64 := []uint64{0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000, 0x8000000000000001, 0xfffffffffffffffe, 0xffffffffffffffff, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa, 0xffffffff, 0x100000000}
	p32 := func() uint32 {
		if r.IntN(3) == 0 {
			return e32[r.IntN(len(e32))]
		}
		return r.Uint32()
	}
	p64 := func() uint64 {
		if r.IntN(3) == 0 {
			return e64[r.IntN(len(e64))]
		}
		return r.Uint64()
	}
	fvals := []uint64{
		0, 0x8000000000000000, // +0, -0
		math.Float64bits(1), math.Float64bits(-1), math.Float64bits(0.1), math.Float64bits(1e308),
		math.Float64bits(math.Inf(1)), math.Float64bits(math.Inf(-1)),
		0x7ff8000000000000, 0x7ff8000000000123, 0xfff8000000000abc, // quiet NaNs with payloads
		0x0000000000000001, 0x000fffffffffffff, // subnormals
		math.Float64bits(math.MaxFloat64), math.Float64bits(-math.MaxFloat64),
	}
	pf := func() uint64 {
		if r.IntN(2) == 0 {
			return fvals[r.IntN(len(fvals))]
		}
		return math.Float64bits(r.NormFloat64() * math.Pow(10, float64(r.IntN(20)-10)))
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		line := func(kind, op string, a, b, ret, state any) {
			fmt.Fprintf(w, "%s %s %v %v %v %v\n", kind, op, a, b, ret, state)
		}
		intOps := []string{"load", "racyload", "store", "racystore", "add", "racyadd", "swap", "cas", "cas"}
		uintOps := append(append([]string{}, intOps...), "and", "or", "xor", "casp", "casp")
		for round := 0; round < 40; round++ {
			// Int32.
			{
				v := atomicbitops.FromInt32(int32(p32()))
				line("i32", "new", v.RacyLoad(), "-", "-", v.RacyLoad())
				for i := 0; i < 25; i++ {
					op := intOps[r.IntN(len(intOps))]
					a, b := int32(p32()), int32(p32())
					if op == "cas" && r.IntN(2) == 0 {
						a = v.RacyLoad()
					}
					var ret any = "-"
					switch op {
					case "load":
						ret = v.Load()
					case "racyload":
						ret = v.RacyLoad()
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "add":
						ret = v.Add(a)
					case "racyadd":
						ret = v.RacyAdd(a)
					case "swap":
						ret = v.Swap(a)
					case "cas":
						ret = v.CompareAndSwap(a, b)
					}
					line("i32", op, a, b, ret, v.RacyLoad())
				}
			}
			// Uint32.
			{
				v := atomicbitops.FromUint32(p32())
				line("u32", "new", v.RacyLoad(), "-", "-", v.RacyLoad())
				for i := 0; i < 25; i++ {
					op := uintOps[r.IntN(len(uintOps))]
					a, b := p32(), p32()
					if (op == "cas" || op == "casp") && r.IntN(2) == 0 {
						a = v.RacyLoad()
					}
					var ret any = "-"
					switch op {
					case "load":
						ret = v.Load()
					case "racyload":
						ret = v.RacyLoad()
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "add":
						ret = v.Add(a)
					case "racyadd":
						ret = v.RacyAdd(a)
					case "swap":
						ret = v.Swap(a)
					case "cas":
						ret = v.CompareAndSwap(a, b)
					case "and":
						atomicbitops.AndUint32(&v, a)
					case "or":
						atomicbitops.OrUint32(&v, a)
					case "xor":
						atomicbitops.XorUint32(&v, a)
					case "casp":
						ret = atomicbitops.CompareAndSwapUint32(&v, a, b)
					}
					line("u32", op, a, b, ret, v.RacyLoad())
				}
			}
			// Int64.
			{
				v := atomicbitops.FromInt64(int64(p64()))
				line("i64", "new", v.RacyLoad(), "-", "-", v.RacyLoad())
				for i := 0; i < 25; i++ {
					op := intOps[r.IntN(len(intOps))]
					a, b := int64(p64()), int64(p64())
					if op == "cas" && r.IntN(2) == 0 {
						a = v.RacyLoad()
					}
					var ret any = "-"
					switch op {
					case "load":
						ret = v.Load()
					case "racyload":
						ret = v.RacyLoad()
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "add":
						ret = v.Add(a)
					case "racyadd":
						ret = v.RacyAdd(a)
					case "swap":
						ret = v.Swap(a)
					case "cas":
						ret = v.CompareAndSwap(a, b)
					}
					line("i64", op, a, b, ret, v.RacyLoad())
				}
			}
			// Uint64.
			{
				v := atomicbitops.FromUint64(p64())
				line("u64", "new", v.RacyLoad(), "-", "-", v.RacyLoad())
				ops := append(append([]string{}, uintOps...), "storerelaxed")
				for i := 0; i < 25; i++ {
					op := ops[r.IntN(len(ops))]
					a, b := p64(), p64()
					if (op == "cas" || op == "casp") && r.IntN(2) == 0 {
						a = v.RacyLoad()
					}
					var ret any = "-"
					switch op {
					case "load":
						ret = v.Load()
					case "racyload":
						ret = v.RacyLoad()
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "storerelaxed":
						v.StoreRelaxed(a)
					case "add":
						ret = v.Add(a)
					case "racyadd":
						ret = v.RacyAdd(a)
					case "swap":
						ret = v.Swap(a)
					case "cas":
						ret = v.CompareAndSwap(a, b)
					case "and":
						atomicbitops.AndUint64(&v, a)
					case "or":
						atomicbitops.OrUint64(&v, a)
					case "xor":
						atomicbitops.XorUint64(&v, a)
					case "casp":
						ret = atomicbitops.CompareAndSwapUint64(&v, a, b)
					}
					line("u64", op, a, b, ret, v.RacyLoad())
				}
			}
			// Bool. "u32store" writes the embedded Uint32 directly, so Load
			// sees values other than 0 and 1.
			{
				v := atomicbitops.FromBool(r.IntN(2) == 0)
				line("bool", "new", v.RacyLoad(), "-", "-", v.Uint32.RacyLoad())
				boolOps := []string{"load", "racyload", "store", "racystore", "swap", "cas", "cas", "u32store"}
				for i := 0; i < 15; i++ {
					op := boolOps[r.IntN(len(boolOps))]
					a, b := r.IntN(2) == 0, r.IntN(2) == 0
					var ret any = "-"
					var arg any = a
					switch op {
					case "load":
						ret = v.Load()
					case "racyload":
						ret = v.RacyLoad()
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "swap":
						ret = v.Swap(a)
					case "cas":
						ret = v.CompareAndSwap(a, b)
					case "u32store":
						u := p32()
						arg = u
						v.Uint32.Store(u)
						ret = v.Load()
					}
					line("bool", op, arg, b, ret, v.Uint32.RacyLoad())
				}
			}
			// Float64.
			{
				v := atomicbitops.FromFloat64(math.Float64frombits(pf()))
				hex := func(f float64) string { return fmt.Sprintf("%016x", math.Float64bits(f)) }
				line("f64", "new", hex(v.RacyLoad()), "-", "-", hex(v.RacyLoad()))
				fOps := []string{"load", "racyload", "store", "racystore", "swap", "cas", "cas", "add", "add", "add"}
				for i := 0; i < 20; i++ {
					op := fOps[r.IntN(len(fOps))]
					a, b := math.Float64frombits(pf()), math.Float64frombits(pf())
					if op == "cas" && r.IntN(2) == 0 {
						a = v.RacyLoad()
					}
					var ret any = "-"
					switch op {
					case "load":
						ret = hex(v.Load())
					case "racyload":
						ret = hex(v.RacyLoad())
					case "store":
						v.Store(a)
					case "racystore":
						v.RacyStore(a)
					case "swap":
						ret = hex(v.Swap(a))
					case "cas":
						ret = v.CompareAndSwap(a, b)
					case "add":
						v.Add(a)
					}
					line("f64", op, hex(a), hex(b), ret, hex(v.RacyLoad()))
				}
			}
		}
	})
}

// goldenSync writes seqcount.txt, gate.txt, rwmutex.txt, and mutex.txt.
func goldenSync(dir string) error {
	if err := goldenSeqCount(filepath.Join(dir, "seqcount.txt")); err != nil {
		return err
	}
	if err := goldenGate(filepath.Join(dir, "gate.txt")); err != nil {
		return err
	}
	if err := goldenRWMutex(filepath.Join(dir, "rwmutex.txt")); err != nil {
		return err
	}
	return goldenMutex(filepath.Join(dir, "mutex.txt"))
}

// seqEpoch exposes SeqCount.epoch, its only field.
func seqEpoch(s *sync.SeqCount) *uint32 { return (*uint32)(unsafe.Pointer(s)) }

// goldenSeqCount writes lines "<op> <arg> <epoch> <ret...>". "new <e>" starts
// a SeqCount whose epoch is e. Ops: br (BeginRead, only when not in a writer
// section), ro (ReadOk), bw (BeginWrite), bwo (BeginWriteOk), ew (EndWrite).
// ret is the rest of the line and may be "panic <message>".
func goldenSeqCount(p string) error {
	r := rand.New(rand.NewPCG(31, 32))
	starts := []uint32{0, 1, 2, 0x7ffffffe, 0x7fffffff, 0xfffffffc, 0xfffffffd, 0xfffffffe, 0xffffffff}
	return createText(p, func(w *bufio.Writer) {
		for round := 0; round < 60; round++ {
			var s sync.SeqCount
			*seqEpoch(&s) = starts[r.IntN(len(starts))]
			if r.IntN(3) == 0 {
				*seqEpoch(&s) = r.Uint32()
			}
			fmt.Fprintf(w, "new %d %d -\n", *seqEpoch(&s), *seqEpoch(&s))
			var last sync.SeqCountEpoch
			ops := []string{"br", "br", "ro", "ro", "bw", "bwo", "ew", "ew"}
			for i := 0; i < 30; i++ {
				op := ops[r.IntN(len(ops))]
				arg := last
				if r.IntN(4) == 0 {
					arg = sync.SeqCountEpoch(*seqEpoch(&s) + uint32(r.IntN(5)) - 2)
				}
				var ret string
				switch op {
				case "br":
					if *seqEpoch(&s)&1 != 0 {
						continue // Would spin forever on one goroutine.
					}
					last = s.BeginRead()
					arg = 0
					ret = fmt.Sprint(uint32(last))
				case "ro":
					ret = fmt.Sprint(s.ReadOk(arg))
				case "bw":
					arg = 0
					ret = catch("-", s.BeginWrite)
				case "bwo":
					ret = fmt.Sprint(s.BeginWriteOk(arg))
				case "ew":
					arg = 0
					ret = catch("-", s.EndWrite)
				}
				fmt.Fprintf(w, "%s %d %d %s\n", op, uint32(arg), *seqEpoch(&s), ret)
			}
		}
	})
}

var (
	gateUserCountOff = fieldOffset(reflect.TypeFor[sync.Gate](), "userCount")
	gateClosingGOff  = fieldOffset(reflect.TypeFor[sync.Gate](), "closingG")
	rwReaderCountOff = fieldOffset(reflect.TypeFor[sync.CrossGoroutineRWMutex](), "readerCount")
	rwReaderWaitOff  = fieldOffset(reflect.TypeFor[sync.CrossGoroutineRWMutex](), "readerWait")
)

func fieldOffset(t reflect.Type, name string) uintptr {
	f, ok := t.FieldByName(name)
	if !ok {
		panic(fmt.Sprintf("%v has no field %s", t, name))
	}
	return f.Offset
}

func gateFields(g *sync.Gate) (*int32, *uintptr) {
	b := unsafe.Pointer(g)
	return (*int32)(unsafe.Add(b, gateUserCountOff)), (*uintptr)(unsafe.Add(b, gateClosingGOff))
}

// goldenGate writes lines "<op> <userCount> <closingG> <ret...>". "new" sets
// both fields directly; closingG is only ever 0 or preparingG (1) here. Ops:
// en (Enter), lv (Leave), cl (Close). Close is skipped when it would park.
func goldenGate(p string) error {
	r := rand.New(rand.NewPCG(41, 42))
	counts := []int32{0, 0, 0, 1, 2, 5, math.MaxInt32, math.MaxInt32 - 1, math.MinInt32, math.MinInt32 + 1, math.MinInt32 + 3, -1}
	return createText(p, func(w *bufio.Writer) {
		for round := 0; round < 80; round++ {
			var g sync.Gate
			uc, cg := gateFields(&g)
			*uc = counts[r.IntN(len(counts))]
			if r.IntN(4) == 0 {
				*cg = 1
			}
			fmt.Fprintf(w, "new %d %d -\n", *uc, *cg)
			ops := []string{"en", "en", "lv", "lv", "cl"}
			for i := 0; i < 20; i++ {
				op := ops[r.IntN(len(ops))]
				var ret string
				switch op {
				case "en":
					ret = fmt.Sprint(g.Enter())
				case "lv":
					ret = catch("-", g.Leave)
				case "cl":
					// Predict whether Close would park.
					if c := *uc; c != math.MinInt32 {
						v := c + math.MinInt32
						if v != math.MinInt32 && v < 0 && *cg == 0 {
							continue
						}
					}
					ret = catch("-", g.Close)
				}
				fmt.Fprintf(w, "%s %d %d %s\n", op, *uc, *cg, ret)
			}
		}
	})
}

func rwFields(m *sync.CrossGoroutineRWMutex) (*int32, *int32, *int32) {
	b := unsafe.Pointer(m)
	// w (a sync.Mutex) starts the struct; its first word is the mutex state.
	return (*int32)(unsafe.Add(b, rwReaderCountOff)), (*int32)(unsafe.Add(b, rwReaderWaitOff)), (*int32)(b)
}

// goldenRWMutex writes lines "<op> <readerCount> <readerWait> <wLocked> <ret...>".
// Ops: trl (TryRLock), tl (TryLock), rl (RLock), ru (RUnlock), l (Lock),
// u (Unlock), dl (DowngradeLock). Blocking ops are skipped. After a panic the
// next line is "new", since Go leaves the mutex corrupt.
func goldenRWMutex(p string) error {
	r := rand.New(rand.NewPCG(51, 52))
	return createText(p, func(w *bufio.Writer) {
		for round := 0; round < 150; round++ {
			var m sync.CrossGoroutineRWMutex
			rc, rw, ws := rwFields(&m)
			fmt.Fprintf(w, "new %d %d %t -\n", *rc, *rw, *ws&1 != 0)
			ops := []string{"trl", "trl", "tl", "rl", "rl", "ru", "ru", "ru", "l", "u", "u", "dl"}
			for i := 0; i < 30; i++ {
				op := ops[r.IntN(len(ops))]
				var ret string
				switch op {
				case "trl":
					ret = fmt.Sprint(m.TryRLock())
				case "tl":
					ret = fmt.Sprint(m.TryLock())
				case "rl":
					if *rc+1 < 0 {
						continue
					}
					ret = catch("-", m.RLock)
				case "ru":
					ret = catch("-", m.RUnlock)
				case "l":
					if *ws&1 != 0 || *rc != 0 {
						continue
					}
					ret = catch("-", m.Lock)
				case "u":
					ret = catch("-", m.Unlock)
				case "dl":
					ret = catch("-", m.DowngradeLock)
				}
				fmt.Fprintf(w, "%s %d %d %t %s\n", op, *rc, *rw, *ws&1 != 0, ret)
				if strings.HasPrefix(ret, "panic") {
					break
				}
			}
		}
	})
}

// goldenMutex writes lines "<op> <locked> <ret>" for CrossGoroutineMutex.
// Ops: tl (TryLock), l (Lock, only when unlocked), u (Unlock, only when
// locked; Go aborts the process otherwise).
func goldenMutex(p string) error {
	r := rand.New(rand.NewPCG(61, 62))
	return createText(p, func(w *bufio.Writer) {
		var m sync.CrossGoroutineMutex
		locked := func() bool { return *(*int32)(unsafe.Pointer(&m))&1 != 0 }
		for i := 0; i < 300; i++ {
			op := []string{"tl", "l", "u"}[r.IntN(3)]
			ret := "-"
			switch op {
			case "tl":
				ret = fmt.Sprint(m.TryLock())
			case "l":
				if locked() {
					continue
				}
				m.Lock()
			case "u":
				if !locked() {
					continue
				}
				m.Unlock()
			}
			fmt.Fprintf(w, "%s %t %s\n", op, locked(), ret)
		}
	})
}

// goldenSleep writes vectors.txt with lines "<op> <arg> <asserted> <ret...>".
// asserted has one 0/1 digit per waker (IsAsserted). Ops: new (fresh
// Sleeper), add i (AddWaker), as i (Assert), cl i (Clear), ia i (IsAsserted),
// f0 (Fetch(false)), f1 (Fetch(true)), af i (AssertAndFetch), done (Done).
// Fetch results are waker indexes, or -1 for nil. Blocking calls are skipped.
func goldenSleep(dir string) error {
	const n = 8
	r := rand.New(rand.NewPCG(71, 72))
	var wakers [n]sleep.Waker
	index := func(w *sleep.Waker) int {
		for i := range wakers {
			if w == &wakers[i] {
				return i
			}
		}
		return -1
	}
	asserted := func() string {
		var b strings.Builder
		for i := range wakers {
			if wakers[i].IsAsserted() {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		return b.String()
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		s := new(sleep.Sleeper)
		var added []int // Order of AddWaker calls on s.
		isAdded := func(i int) int {
			for k, j := range added {
				if j == i {
					return k
				}
			}
			return -1
		}
		fmt.Fprintf(w, "new - %s -\n", asserted())
		ops := []string{"add", "add", "as", "as", "as", "as", "cl", "ia", "f0", "f0", "f1", "af", "done"}
		for step := 0; step < 3000; step++ {
			op := ops[r.IntN(len(ops))]
			i := r.IntN(n)
			arg := fmt.Sprint(i)
			var ret string
			switch op {
			case "add":
				k := isAdded(i)
				if k == 0 {
					// The first waker added has nil allWakersNext; adding it
					// again corrupts the list instead of panicking.
					continue
				}
				ret = catch("-", func() { s.AddWaker(&wakers[i]) })
				if k < 0 {
					added = append(added, i)
				}
			case "as":
				wakers[i].Assert()
				ret = "-"
			case "cl":
				ret = fmt.Sprint(wakers[i].Clear())
			case "ia":
				ret = fmt.Sprint(wakers[i].IsAsserted())
			case "f0":
				arg = "-"
				ret = fmt.Sprint(index(s.Fetch(false)))
			case "f1":
				arg = "-"
				ready := false
				for _, j := range added {
					ready = ready || wakers[j].IsAsserted()
				}
				if !ready {
					continue
				}
				ret = fmt.Sprint(index(s.Fetch(true)))
			case "af":
				if isAdded(i) < 0 {
					continue
				}
				ret = fmt.Sprint(index(s.AssertAndFetch(&wakers[i])))
			case "done":
				arg = "-"
				s.Done()
				s = new(sleep.Sleeper)
				added = added[:0]
				ret = "-"
			}
			fmt.Fprintf(w, "%s %s %s %s\n", op, arg, asserted(), ret)
		}
	})
}
