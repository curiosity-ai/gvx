//go:build ignore

package main

// Emitter for the ext4lite engine goldens. It runs inside a copy of
// pkg/sentry/fsimpl/ext4lite (see golden_ext4lite.go). Each scenario formats
// a volume in an in-memory host file and drives the node API with a scripted
// or seeded random list of operations. Every operation prints its inputs, its
// result, and a digest of the host calls that it made, so the C# replay needs
// no random source. Checkpoints print a digest of the whole image, and every
// scenario ends with a structural dump of a read-only mount.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"sort"
	"time"

	gverrors "z.gfire.dev/gvx/pkg/errors"
)

// shadowRandState feeds the UUID and the hash seed of mkfs.
var shadowRandState uint32

func shadowRand(b []byte) {
	for i := range b {
		shadowRandState = shadowRandState*1664525 + 1013904223
		b[i] = byte(shadowRandState >> 24)
	}
}

var e4Now = time.Unix(1700000000, 123456789)

// e4Trace digests the host calls of the memory file.
type e4Trace struct {
	h     uint64
	calls int
}

// e4TraceOp names one op ("scenario:k") whose host calls go to stderr.
var e4TraceOp = os.Getenv("E4_TRACE_OP")

var e4TraceOn bool

func (t *e4Trace) add(s string) {
	if e4TraceOn {
		if f, err := os.OpenFile(os.Getenv("E4_TRACE_OUT"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintln(f, "trace", s)
			f.Close()
		}
	}
	f := fnv.New64a()
	var b [8]byte
	for i := range b {
		b[i] = byte(t.h >> (8 * i))
	}
	f.Write(b[:])
	f.Write([]byte(s))
	t.h = f.Sum64()
	t.calls++
}

func e4Sum(p []byte) uint64 {
	f := fnv.New64a()
	f.Write(p)
	return f.Sum64()
}

// e4MemFile is a hostFile in memory. Sync snapshots the data; a crash rolls
// the data back to the last snapshot.
type e4MemFile struct {
	data   []byte
	synced []byte
	tier   storageTier
	avail  uint64
	tr     e4Trace
}

func (m *e4MemFile) ReadAt(p []byte, off int64) (int, error) {
	m.tr.add(fmt.Sprintf("R %d %d", off, len(p)))
	n := 0
	if off < int64(len(m.data)) {
		n = copy(p, m.data[off:])
	}
	clear(p[n:])
	return len(p), nil
}

func (m *e4MemFile) WriteAt(p []byte, off int64) (int, error) {
	m.tr.add(fmt.Sprintf("W %d %d %x", off, len(p), e4Sum(p)))
	if end := off + int64(len(p)); end > int64(len(m.data)) {
		m.data = append(m.data, make([]byte, end-int64(len(m.data)))...)
	}
	copy(m.data[off:], p)
	return len(p), nil
}

func (m *e4MemFile) Sync() error {
	m.tr.add("S")
	m.synced = bytes.Clone(m.data)
	return nil
}

func (m *e4MemFile) Size() (int64, error) { return int64(len(m.data)), nil }

func (m *e4MemFile) EnsureSize(size int64) error {
	m.tr.add(fmt.Sprintf("E %d", size))
	if size <= int64(len(m.data)) {
		return nil
	}
	if m.tier == tierFallback {
		size = (size + fallbackStep - 1) &^ (fallbackStep - 1)
	}
	m.data = append(m.data, make([]byte, size-int64(len(m.data)))...)
	return nil
}

func (m *e4MemFile) Truncate(size int64) error {
	m.tr.add(fmt.Sprintf("T %d", size))
	if size < int64(len(m.data)) {
		m.data = m.data[:size]
	} else {
		m.data = append(m.data, make([]byte, size-int64(len(m.data)))...)
	}
	return nil
}

func (m *e4MemFile) PunchHole(off, length int64) error {
	m.tr.add(fmt.Sprintf("P %d %d", off, length))
	if m.tier == tierFallback {
		return nil
	}
	end := min(off+length, int64(len(m.data)))
	if off < end {
		clear(m.data[off:end])
	}
	return nil
}

func (m *e4MemFile) EnsureRange(off, length int64) error {
	m.tr.add(fmt.Sprintf("G %d %d", off, length))
	if end := off + length; end > int64(len(m.data)) {
		m.data = append(m.data, make([]byte, end-int64(len(m.data)))...)
	}
	return nil
}

func (m *e4MemFile) AvailBytes() (uint64, error) { return m.avail, nil }

func (m *e4MemFile) Tier() storageTier { return m.tier }

func (m *e4MemFile) Close() error {
	m.tr.add("C")
	return nil
}

// e4Err formats an engine error as the errno of toLinuxErr and the message.
func e4Err(err error) string {
	if err == nil {
		return "ok"
	}
	le := toLinuxErr(err)
	var ge *gverrors.Error
	no := 0
	if errors.As(le, &ge) {
		no = int(ge.Errno())
	}
	return fmt.Sprintf("err %d %q", no, err.Error())
}

func e4Pattern(seed uint32, n int) []byte {
	b := make([]byte, n)
	x := seed*2654435761 + 1
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return b
}

// e4Run is the state of one scenario.
type e4Run struct {
	w    *bufio.Writer
	f    *e4MemFile
	v    *volume
	k    int
	held map[uint32]*node
	rng  *rand.Rand
	// files and dirs list the live inodes that the random driver picks from.
	files []uint32
	dirs  []uint32
	names    int
	scenario string
}

func (r *e4Run) printf(format string, args ...any) { fmt.Fprintf(r.w, format, args...) }

// op prints one operation line: its inputs, its result, and the host calls.
func (r *e4Run) op(desc string, fn func() string) {
	e4TraceOn = e4TraceOp == fmt.Sprintf("%s:%d", r.scenario, r.k)
	defer func() { e4TraceOn = false }()
	before := r.f.tr
	res := fn()
	r.printf("op %d %s = %s | %d %016x\n", r.k, desc, res, r.f.tr.calls-before.calls, r.f.tr.h)
	r.k++
}

func (r *e4Run) image(tag string) {
	s := sha256.Sum256(r.f.data)
	r.printf("image %s %d %s\n", tag, len(r.f.data), hex.EncodeToString(s[:16]))
}

func (r *e4Run) open(opts volumeOptions) error {
	opts.now = func() time.Time { return e4Now }
	v, err := openVolume(r.f, opts)
	if err != nil {
		return err
	}
	v.assertGate.Store(true)
	r.v = v
	return nil
}

func (r *e4Run) withNode(ino uint32, fn func(n *node) string) string {
	if n := r.held[ino]; n != nil {
		return fn(n)
	}
	n, err := r.v.getNode(ino)
	if err != nil {
		return e4Err(err)
	}
	defer r.v.putNode(n)
	return fn(n)
}

// gated runs fn as one guest operation.
func (r *e4Run) gated(fn func() string) string {
	r.v.gate.enterOp()
	defer r.v.gate.exit()
	return fn()
}

func (r *e4Run) create(parent uint32, name string, mode uint16) string {
	return r.withNode(parent, func(p *node) string {
		return r.gated(func() string {
			n, err := r.v.newNode(mode, 1000, 1000, 0, tstamp{sec: e4Now.Unix(), nsec: uint32(e4Now.Nanosecond())})
			if err != nil {
				return e4Err(err)
			}
			fail := func(err error) string {
				n.mu.Lock()
				n.links = 0
				n.mu.Unlock()
				r.v.putNode(n)
				return e4Err(err)
			}
			isDir := mode&modeTypeMask == modeDir
			if isDir {
				if err := n.initDir(parent); err != nil {
					return fail(err)
				}
			}
			n.mu.Lock()
			n.links = 1
			if isDir {
				n.links = 2
			}
			n.markDirtyLocked()
			n.mu.Unlock()
			if err := p.addEntry(name, n.ino, n.fileType()); err != nil {
				return fail(err)
			}
			if isDir {
				p.mu.Lock()
				p.links++
				p.markDirtyLocked()
				p.mu.Unlock()
				r.dirs = append(r.dirs, n.ino)
			} else if mode&modeTypeMask == modeRegular {
				r.files = append(r.files, n.ino)
			}
			ino := n.ino
			r.v.putNode(n)
			return fmt.Sprintf("ok ino=%d", ino)
		})
	})
}

func (r *e4Run) symlink(parent uint32, name, target string) string {
	return r.withNode(parent, func(p *node) string {
		return r.gated(func() string {
			n, err := r.v.newNode(modeSymlink|0o777, 1000, 1000, 0, tstamp{sec: e4Now.Unix(), nsec: uint32(e4Now.Nanosecond())})
			if err != nil {
				return e4Err(err)
			}
			if _, err := n.writeAt([]byte(target), 0); err != nil {
				r.v.putNode(n)
				return e4Err(err)
			}
			n.mu.Lock()
			n.links = 1
			n.markDirtyLocked()
			n.mu.Unlock()
			if err := p.addEntry(name, n.ino, n.fileType()); err != nil {
				n.mu.Lock()
				n.links = 0
				n.mu.Unlock()
				r.v.putNode(n)
				return e4Err(err)
			}
			ino := n.ino
			r.v.putNode(n)
			return fmt.Sprintf("ok ino=%d", ino)
		})
	})
}

func (r *e4Run) unlink(parent uint32, name string) string {
	return r.withNode(parent, func(p *node) string {
		ino, _, err := p.lookup(name)
		if err != nil {
			return e4Err(err)
		}
		return r.withNode(ino, func(c *node) string {
			if c.isDir() {
				empty, err := c.isEmptyDir()
				if err != nil {
					return e4Err(err)
				}
				if !empty {
					return "notempty"
				}
			}
			return r.gated(func() string {
				if err := p.removeEntry(name); err != nil {
					return e4Err(err)
				}
				c.mu.Lock()
				isDir := c.isDir()
				if isDir {
					c.links = 0
				} else if c.links > 0 {
					c.links--
				}
				c.markDirtyLocked()
				c.mu.Unlock()
				if isDir {
					p.mu.Lock()
					p.links--
					p.markDirtyLocked()
					p.mu.Unlock()
				}
				return "ok"
			})
		})
	})
}

func (r *e4Run) link(parent uint32, name string, ino uint32) string {
	return r.withNode(parent, func(p *node) string {
		return r.withNode(ino, func(c *node) string {
			if c.isDir() {
				return "isdir"
			}
			return r.gated(func() string {
				if err := p.addEntry(name, c.ino, c.fileType()); err != nil {
					return e4Err(err)
				}
				c.mu.Lock()
				c.links++
				c.markDirtyLocked()
				c.mu.Unlock()
				return "ok"
			})
		})
	})
}

func (r *e4Run) write(ino uint32, off int64, n int, seed uint32) string {
	return r.withNode(ino, func(nd *node) string {
		return r.gated(func() string {
			w, err := nd.writeAt(e4Pattern(seed, n), off)
			return fmt.Sprintf("%d %s", w, e4Err(err))
		})
	})
}

func (r *e4Run) read(ino uint32, off int64, n int) string {
	return r.withNode(ino, func(nd *node) string {
		buf := make([]byte, n)
		got, err := nd.readAt(buf, off)
		return fmt.Sprintf("%d %x %s", got, e4Sum(buf[:got]), e4Err(err))
	})
}

func (r *e4Run) nodeOp(ino uint32, fn func(n *node) error) string {
	return r.withNode(ino, func(nd *node) string {
		return r.gated(func() string { return e4Err(fn(nd)) })
	})
}

func (r *e4Run) stat(ino uint32) string {
	return r.withNode(ino, func(n *node) string {
		n.mu.RLock()
		defer n.mu.RUnlock()
		return fmt.Sprintf("mode=%o links=%d size=%d blocks=%d flags=%x exts=%s", n.mode, n.links, n.size, n.nblocks, n.flags, e4Exts(n.exts))
	})
}

func e4Exts(list []extent) string {
	var b bytes.Buffer
	b.WriteString("[")
	for i, e := range list {
		if i > 0 {
			b.WriteString(",")
		}
		u := ""
		if e.uninit {
			u = "u"
		}
		fmt.Fprintf(&b, "%d+%d@%d%s", e.lblk, e.n, e.pblk, u)
	}
	b.WriteString("]")
	return b.String()
}

func (r *e4Run) readdir(ino uint32, pos uint64) string {
	return r.withNode(ino, func(n *node) string {
		ents, err := n.entriesFrom(pos)
		if err != nil {
			return e4Err(err)
		}
		var b bytes.Buffer
		for _, e := range ents {
			fmt.Fprintf(&b, " %q:%d:%d:%d", e.name, e.ino, e.ft, e.next)
		}
		return "ok" + b.String()
	})
}

func (r *e4Run) sync() string { return e4Err(r.v.sync()) }

func (r *e4Run) closeVol() string { return e4Err(r.v.close()) }

func (r *e4Run) releaseHeld() {
	inos := make([]uint32, 0, len(r.held))
	for ino := range r.held {
		inos = append(inos, ino)
	}
	sort.Slice(inos, func(i, j int) bool { return inos[i] < inos[j] })
	for _, ino := range inos {
		r.v.putNode(r.held[ino])
	}
	r.held = map[uint32]*node{}
}

// crash drops the volume and rolls the memory file back to the last sync.
func (r *e4Run) crash() {
	r.held = map[uint32]*node{}
	r.f.data = bytes.Clone(r.f.synced)
	r.v = nil
}

// dump walks the tree of a read-only mount and prints every inode.
func (r *e4Run) dump() {
	v, err := openVolume(r.f, volumeOptions{readOnly: true, now: func() time.Time { return e4Now }})
	if err != nil {
		r.printf("dump %s\n", e4Err(err))
		return
	}
	r.printf("dump groups=%d free=%d/%d\n", len(v.groups), v.freeBlocksTotal, v.freeInodesTotal)
	seen := map[uint32]bool{}
	var walk func(path string, ino uint32)
	walk = func(path string, ino uint32) {
		if seen[ino] {
			r.printf("node %s loop %d\n", path, ino)
			return
		}
		n, err := v.getNode(ino)
		if err != nil {
			r.printf("node %s %s\n", path, e4Err(err))
			return
		}
		defer v.putNode(n)
		buf := make([]byte, min(n.size, 1<<26))
		got, _ := n.readAt(buf, 0)
		names, _ := n.listXattr()
		var xs bytes.Buffer
		for _, x := range names {
			val, _ := n.getXattr(x)
			fmt.Fprintf(&xs, " %s=%x", x, e4Sum(val))
		}
		r.printf("node %s ino=%d mode=%o links=%d size=%d blocks=%d data=%x exts=%s xattrs=[%s]\n", path, ino, n.mode, n.links, n.size, n.nblocks, e4Sum(buf[:got]), e4Exts(n.exts), xs.String())
		if !n.isDir() {
			return
		}
		seen[ino] = true
		ents, err := n.entriesFrom(0)
		if err != nil {
			r.printf("dir %s %s\n", path, e4Err(err))
			return
		}
		for _, e := range ents {
			if e.name == "." || e.name == ".." {
				continue
			}
			walk(path+"/"+e.name, e.ino)
		}
	}
	walk("", rootIno)
	_ = v.close()
}

// blocks prints every nonzero block of the image, compressed, so the C#
// reader can mount the Go image.
func (r *e4Run) blocks() {
	var raw bytes.Buffer
	for b := 0; b*blockSize < len(r.f.data); b++ {
		blk := r.f.data[b*blockSize : min(len(r.f.data), (b+1)*blockSize)]
		if bytes.Count(blk, []byte{0}) == len(blk) {
			continue
		}
		fmt.Fprintf(&raw, "%08x", b)
		raw.Write(blk)
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(raw.Bytes())
	zw.Close()
	r.printf("blocks %d %s\n", len(r.f.data), base64.StdEncoding.EncodeToString(z.Bytes()))
}

func e4NewRun(w *bufio.Writer, name string, tier storageTier) *e4Run {
	h := fnv.New64a()
	h.Write([]byte(name))
	seed := h.Sum64()
	shadowRandState = uint32(seed)
	r := &e4Run{
		w:    w,
		f:    &e4MemFile{tier: tier, avail: 1 << 40},
		held: map[uint32]*node{},
		rng:  rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		dirs:     []uint32{rootIno},
		scenario: name,
	}
	fmt.Fprintf(w, "scenario %s tier=%d seed=%d\n", name, tier, uint32(seed))
	r.op("mkfs", func() string { return e4Err(formatVolume(r.f, e4Now)) })
	r.op("open", func() string { return e4Err(r.open(volumeOptions{})) })
	return r
}

func (r *e4Run) finish() {
	r.releaseHeld()
	r.op("close", r.closeVol)
	r.image("final")
	r.dump()
}

func (r *e4Run) name() string {
	r.names++
	return fmt.Sprintf("n%03d", r.names)
}

func (r *e4Run) pick(list []uint32) uint32 { return list[r.rng.IntN(len(list))] }

// randomOps runs count seeded random operations.
func (r *e4Run) randomOps(count int, maxOff int64) {
	for range count {
		switch k := r.rng.IntN(100); {
		case k < 10:
			p, name, mode := r.pick(r.dirs), r.name(), uint16(modeRegular|0o644)
			r.op(fmt.Sprintf("create %d %s %o", p, name, mode), func() string { return r.create(p, name, mode) })
		case k < 14:
			p, name, mode := r.pick(r.dirs), r.name(), uint16(modeDir|0o755)
			r.op(fmt.Sprintf("create %d %s %o", p, name, mode), func() string { return r.create(p, name, mode) })
		case k < 16:
			p, name := r.pick(r.dirs), r.name()
			tlen := 1 + r.rng.IntN(200)
			target := string(bytes.Repeat([]byte("t"), tlen))
			r.op(fmt.Sprintf("symlink %d %s %d", p, name, tlen), func() string { return r.symlink(p, name, target) })
		case k < 40 && len(r.files) > 0:
			ino := r.pick(r.files)
			off := r.rng.Int64N(maxOff)
			if r.rng.IntN(3) == 0 {
				off &^= blockSize - 1
			}
			n := 1 + r.rng.IntN(3*blockSize)
			if r.rng.IntN(8) == 0 {
				n = 1 + r.rng.IntN(64)
			}
			seed := r.rng.Uint32()
			r.op(fmt.Sprintf("write %d %d %d %d", ino, off, n, seed), func() string { return r.write(ino, off, n, seed) })
		case k < 48 && len(r.files) > 0:
			ino := r.pick(r.files)
			off, n := r.rng.Int64N(maxOff), 1+r.rng.IntN(4*blockSize)
			r.op(fmt.Sprintf("read %d %d %d", ino, off, n), func() string { return r.read(ino, off, n) })
		case k < 53 && len(r.files) > 0:
			ino, size := r.pick(r.files), uint64(r.rng.Int64N(maxOff))
			r.op(fmt.Sprintf("trunc %d %d", ino, size), func() string { return r.nodeOp(ino, func(n *node) error { return n.truncate(size) }) })
		case k < 57 && len(r.files) > 0:
			ino, off, ln := r.pick(r.files), uint64(r.rng.Int64N(maxOff)), uint64(1+r.rng.Int64N(maxOff/2))
			r.op(fmt.Sprintf("punch %d %d %d", ino, off, ln), func() string { return r.nodeOp(ino, func(n *node) error { return n.punchHole(off, ln) }) })
		case k < 61 && len(r.files) > 0:
			ino, off, ln, keep := r.pick(r.files), uint64(r.rng.Int64N(maxOff)), uint64(1+r.rng.Int64N(maxOff/2)), r.rng.IntN(2) == 0
			r.op(fmt.Sprintf("prealloc %d %d %d %t", ino, off, ln, keep), func() string {
				return r.nodeOp(ino, func(n *node) error { return n.preallocate(off, ln, keep) })
			})
		case k < 65 && len(r.files) > 0:
			ino, off, ln, keep := r.pick(r.files), uint64(r.rng.Int64N(maxOff)), uint64(1+r.rng.Int64N(maxOff/2)), r.rng.IntN(2) == 0
			r.op(fmt.Sprintf("zero %d %d %d %t", ino, off, ln, keep), func() string {
				return r.nodeOp(ino, func(n *node) error { return n.zeroRange(off, ln, keep) })
			})
		case k < 67 && len(r.files) > 0:
			ino, off, ln := r.pick(r.files), uint64(r.rng.Int64N(maxOff/blockSize))*blockSize, uint64(1+r.rng.Int64N(maxOff/blockSize/4))*blockSize
			r.op(fmt.Sprintf("collapse %d %d %d", ino, off, ln), func() string {
				return r.nodeOp(ino, func(n *node) error { return n.collapseRange(off, ln) })
			})
		case k < 69 && len(r.files) > 0:
			ino, off, ln := r.pick(r.files), uint64(r.rng.Int64N(maxOff/blockSize))*blockSize, uint64(1+r.rng.Int64N(8))*blockSize
			r.op(fmt.Sprintf("insert %d %d %d", ino, off, ln), func() string {
				return r.nodeOp(ino, func(n *node) error { return n.insertRange(off, ln) })
			})
		case k < 74:
			all := append(append([]uint32{}, r.files...), r.dirs...)
			ino, name := r.pick(all), fmt.Sprintf("user.k%d", r.rng.IntN(6))
			ln, seed, flags := r.rng.IntN(900), r.rng.Uint32(), r.rng.IntN(3)
			r.op(fmt.Sprintf("setx %d %s %d %d %d", ino, name, ln, seed, flags), func() string {
				return r.nodeOp(ino, func(n *node) error { return n.setXattr(name, e4Pattern(seed, ln), flags == 1, flags == 2) })
			})
		case k < 76:
			all := append(append([]uint32{}, r.files...), r.dirs...)
			ino, name := r.pick(all), fmt.Sprintf("user.k%d", r.rng.IntN(6))
			r.op(fmt.Sprintf("rmx %d %s", ino, name), func() string { return r.nodeOp(ino, func(n *node) error { return n.removeXattr(name) }) })
		case k < 78 && len(r.files) > 0:
			p, name, ino := r.pick(r.dirs), r.name(), r.pick(r.files)
			r.op(fmt.Sprintf("link %d %s %d", p, name, ino), func() string { return r.link(p, name, ino) })
		case k < 84:
			p := r.pick(r.dirs)
			var ents []string
			var err error
			r.op(fmt.Sprintf("entries %d", p), func() string {
				ents, err = r.entries(p)
				return fmt.Sprintf("%d %s", len(ents), e4Err(err))
			})
			if err != nil || len(ents) == 0 {
				continue
			}
			name := ents[r.rng.IntN(len(ents))]
			r.op(fmt.Sprintf("unlink %d %s", p, name), func() string { return r.unlink(p, name) })
		case k < 86 && len(r.files) > 0:
			ino := r.pick(r.files)
			r.op(fmt.Sprintf("hold %d", ino), func() string {
				if r.held[ino] != nil {
					return "ok"
				}
				n, err := r.v.getNode(ino)
				if err != nil {
					return e4Err(err)
				}
				r.held[ino] = n
				return "ok"
			})
		case k < 88:
			p, pos := r.pick(r.dirs), uint64(r.rng.IntN(3))*12
			r.op(fmt.Sprintf("readdir %d %d", p, pos), func() string { return r.readdir(p, pos) })
		case k < 91 && len(r.files) > 0:
			ino := r.pick(r.files)
			r.op(fmt.Sprintf("stat %d", ino), func() string { return r.stat(ino) })
		case k < 95:
			r.op("sync", r.sync)
		case k < 97:
			r.op("reopen", func() string {
				r.releaseHeld()
				if s := r.closeVol(); s != "ok" {
					return s
				}
				return e4Err(r.open(volumeOptions{}))
			})
			r.image("reopen")
		case k < 99:
			r.op("crash", func() string {
				r.crash()
				return e4Err(r.open(volumeOptions{}))
			})
			r.image("crash")
		default:
			r.op("statfs", func() string {
				s := r.v.statfs()
				return fmt.Sprintf("%d %d %d %d", s.blocks, s.bfree, s.files, s.ffree)
			})
		}
	}
}

// entries lists the names of a directory other than . and ..
func (r *e4Run) entries(ino uint32) ([]string, error) {
	n, err := r.v.getNode(ino)
	if err != nil {
		return nil, err
	}
	defer r.v.putNode(n)
	ents, err := n.entriesFrom(0)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.name != "." && e.name != ".." {
			out = append(out, e.name)
		}
	}
	return out, nil
}

func main() {
	out, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer out.Close()
	w := bufio.NewWriter(out)
	defer w.Flush()

	for _, sc := range []struct {
		name  string
		tier  storageTier
		ops   int
		max   int64
		blobs bool
	}{
		{"small-native", tierNative, 300, 64 << 10, true},
		{"small-fallback", tierFallback, 300, 64 << 10, false},
		{"large-native", tierNative, 250, 24 << 20, false},
		{"mixed-native", tierNative, 600, 1 << 20, true},
	} {
		r := e4NewRun(w, sc.name, sc.tier)
		r.randomOps(sc.ops, sc.max)
		r.finish()
		if sc.blobs {
			r.blocks()
		}
	}

	// A file with many extents grows a tree of depth 2, then shrinks.
	r := e4NewRun(w, "deep-tree", tierNative)
	r.op("create 2 big 100644", func() string { return r.create(rootIno, "big", modeRegular|0o644) })
	ino := r.files[0]
	for i := range 1500 {
		off := int64(i) * 2 * blockSize
		r.op(fmt.Sprintf("write %d %d %d %d", ino, off, 10, i), func() string { return r.write(ino, off, 10, uint32(i)) })
		if i%200 == 199 {
			r.op("sync", r.sync)
		}
	}
	r.op(fmt.Sprintf("stat %d", ino), func() string { return r.stat(ino) })
	r.op("sync", r.sync)
	r.image("deep")
	r.op(fmt.Sprintf("trunc %d %d", ino, 300*blockSize), func() string { return r.nodeOp(ino, func(n *node) error { return n.truncate(300 * blockSize) }) })
	r.op(fmt.Sprintf("stat %d", ino), func() string { return r.stat(ino) })
	r.finish()

	// An unclean volume with the error bit runs fsckLite at the next mount.
	r = e4NewRun(w, "fsck", tierNative)
	r.randomOps(120, 32<<10)
	r.op("sync", r.sync)
	r.op("set-error", func() string {
		r.releaseHeld()
		r.crash()
		r.f.data[superOffset+sbState] |= stateError
		r.f.synced = bytes.Clone(r.f.data)
		return e4Err(r.open(volumeOptions{}))
	})
	r.printf("notes %q\n", r.v.repairNotes)
	r.image("fsck")
	r.randomOps(60, 32<<10)
	r.finish()
}
