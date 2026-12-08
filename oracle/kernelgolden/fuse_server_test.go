package kernelgolden

// fuseServer is the scripted FUSE server of fuse.txt. It answers requests
// read from /dev/fuse from a small in-memory filesystem, with knobs that
// the script sets: INIT reply fields, entry and attribute validity, error
// injection by opcode, short writes, and interrupt handling.
// tests/Gvx.Tests/FuseServer.cs must stay identical to this file.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
)

var fuseLE = binary.LittleEndian

// fuseOpNames names the opcodes the server knows.
var fuseOpNames = map[uint32]string{
	1: "LOOKUP", 2: "FORGET", 3: "GETATTR", 4: "SETATTR", 5: "READLINK", 6: "SYMLINK",
	8: "MKNOD", 9: "MKDIR", 10: "UNLINK", 11: "RMDIR", 12: "RENAME", 13: "LINK",
	14: "OPEN", 15: "READ", 16: "WRITE", 17: "STATFS", 18: "RELEASE", 20: "FSYNC",
	21: "SETXATTR", 22: "GETXATTR", 23: "LISTXATTR", 24: "REMOVEXATTR", 25: "FLUSH",
	26: "INIT", 27: "OPENDIR", 28: "READDIR", 29: "RELEASEDIR", 34: "ACCESS",
	35: "CREATE", 36: "INTERRUPT", 43: "FALLOCATE",
}

// fuseOpName returns the name of opcode op, or its number.
func fuseOpName(op uint32) string {
	if n, ok := fuseOpNames[op]; ok {
		return n
	}
	return fmt.Sprintf("OP%d", op)
}

// fuseHex formats bytes: hex up to 64 bytes, else the length and FNV-1a hash.
func fuseHex(b []byte) string {
	if len(b) <= 64 {
		return hex.EncodeToString(b)
	}
	h := fnv.New32a()
	h.Write(b)
	return fmt.Sprintf("len=%d,fnv=%08x", len(b), h.Sum32())
}

type fuseSrvXattr struct {
	name  string
	value []byte
}

type fuseSrvKid struct {
	name string
	id   uint64
}

type fuseSrvNode struct {
	id, gen  uint64
	mode     uint32
	nlink    uint32
	uid, gid uint32
	rdev     uint32
	time     uint64
	data     []byte
	target   []byte
	xattrs   []fuseSrvXattr
	kids     []fuseSrvKid
}

type fuseServer struct {
	nodes  map[uint64]*fuseSrvNode
	next   uint64
	fhs    map[uint64]uint64
	nextFh uint64
	tick   uint64
	cfg    map[string]uint64
	errs   map[uint32]int32
	// hold is the number of requests to hold unanswered; held keeps them.
	hold int
	held [][]byte
}

// fuseServerDefaults are the knob values before any fcfg.
var fuseServerDefaults = map[string]uint64{
	"init_major":    7,
	"init_minor":    31,
	"init_flags":    0xffffffff, // AND with the request flags
	"init_maxwrite": 65536,
	"init_maxpages": 32,
	"init_maxbg":    0,
	"init_cong":     0,
	"init_len":      64,
	"entry_valid":   50, // milliseconds
	"attr_valid":    50, // milliseconds
	"open_flags":    0,
	"wshort":        0,
	"intr":          0,
	"rbuf":          135168,
	"readmax":       0,
}

func newFuseServer() *fuseServer {
	s := &fuseServer{
		nodes:  make(map[uint64]*fuseSrvNode),
		next:   2,
		fhs:    make(map[uint64]uint64),
		nextFh: 100,
		tick:   1000,
		cfg:    make(map[string]uint64),
		errs:   make(map[uint32]int32),
	}
	for k, v := range fuseServerDefaults {
		s.cfg[k] = v
	}
	s.nodes[1] = &fuseSrvNode{id: 1, mode: 0o40755, nlink: 2, time: 1000}
	return s
}

func (s *fuseServer) newNode(mode, uid, gid uint32) *fuseSrvNode {
	s.tick++
	n := &fuseSrvNode{id: s.next, mode: mode, nlink: 1, uid: uid, gid: gid, time: s.tick}
	if mode&0o170000 == 0o040000 {
		n.nlink = 2
	}
	s.next++
	s.nodes[n.id] = n
	return n
}

func (s *fuseServer) touch(n *fuseSrvNode) {
	s.tick++
	n.time = s.tick
}

func (s *fuseServer) attr(n *fuseSrvNode) []byte {
	b := make([]byte, 88)
	size := uint64(len(n.data))
	if n.mode&0o170000 == 0o120000 {
		size = uint64(len(n.target))
	}
	fuseLE.PutUint64(b[0:], n.id)
	fuseLE.PutUint64(b[8:], size)
	fuseLE.PutUint64(b[16:], (size+511)/512)
	fuseLE.PutUint64(b[24:], n.time)
	fuseLE.PutUint64(b[32:], n.time)
	fuseLE.PutUint64(b[40:], n.time)
	fuseLE.PutUint32(b[48:], uint32(n.time)*1000)
	fuseLE.PutUint32(b[52:], uint32(n.time)*1000)
	fuseLE.PutUint32(b[56:], uint32(n.time)*1000)
	fuseLE.PutUint32(b[60:], n.mode)
	fuseLE.PutUint32(b[64:], n.nlink)
	fuseLE.PutUint32(b[68:], n.uid)
	fuseLE.PutUint32(b[72:], n.gid)
	fuseLE.PutUint32(b[76:], n.rdev)
	fuseLE.PutUint32(b[80:], 4096)
	return b
}

func (s *fuseServer) entry(n *fuseSrvNode) []byte {
	b := make([]byte, 40, 128)
	fuseLE.PutUint64(b[0:], n.id)
	fuseLE.PutUint64(b[8:], n.gen)
	fuseLE.PutUint64(b[16:], s.cfg["entry_valid"]/1000)
	fuseLE.PutUint64(b[24:], s.cfg["attr_valid"]/1000)
	fuseLE.PutUint32(b[32:], uint32(s.cfg["entry_valid"]%1000)*1000000)
	fuseLE.PutUint32(b[36:], uint32(s.cfg["attr_valid"]%1000)*1000000)
	return append(b, s.attr(n)...)
}

func (s *fuseServer) attrOut(n *fuseSrvNode) []byte {
	b := make([]byte, 16, 104)
	fuseLE.PutUint64(b[0:], s.cfg["attr_valid"]/1000)
	fuseLE.PutUint32(b[8:], uint32(s.cfg["attr_valid"]%1000)*1000000)
	return append(b, s.attr(n)...)
}

// cstr splits a NUL-terminated string off b.
func fuseCstr(b []byte) (string, []byte) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:]
		}
	}
	return string(b), nil
}

func (s *fuseServer) kid(dir *fuseSrvNode, name string) int {
	for i, k := range dir.kids {
		if k.name == name {
			return i
		}
	}
	return -1
}

func (s *fuseServer) addKid(dir *fuseSrvNode, name string, n *fuseSrvNode) {
	dir.kids = append(dir.kids, fuseSrvKid{name: name, id: n.id})
	s.touch(dir)
}

// mkEntry creates a node named name in dir.
func (s *fuseServer) mkEntry(dir *fuseSrvNode, name string, mode, uid, gid uint32) (*fuseSrvNode, int32) {
	if dir == nil || dir.mode&0o170000 != 0o040000 {
		return nil, 20 // ENOTDIR
	}
	if s.kid(dir, name) >= 0 {
		return nil, 17 // EEXIST
	}
	n := s.newNode(mode, uid, gid)
	if mode&0o170000 == 0o040000 {
		dir.nlink++
	}
	s.addKid(dir, name, n)
	return n, 0
}

func fuseReply(unique uint64, errno int32, payload []byte) []byte {
	b := make([]byte, 16+len(payload))
	fuseLE.PutUint32(b[0:], uint32(len(b)))
	fuseLE.PutUint32(b[4:], uint32(-errno))
	fuseLE.PutUint64(b[8:], unique)
	copy(b[16:], payload)
	return b
}

// describe formats a request for the golden.
func (s *fuseServer) describe(req []byte) string {
	if len(req) < 40 {
		return "short " + fuseHex(req)
	}
	return fmt.Sprintf("op=%s u=%d n=%d uid=%d gid=%d pid=%d body=%s",
		fuseOpName(fuseLE.Uint32(req[4:])), fuseLE.Uint64(req[8:]), fuseLE.Uint64(req[16:]),
		fuseLE.Uint32(req[24:]), fuseLE.Uint32(req[28:]), fuseLE.Uint32(req[32:]), fuseHex(req[40:]))
}

// takeHeld removes the held request with ID unique.
func (s *fuseServer) takeHeld(unique uint64) []byte {
	for i, h := range s.held {
		if fuseLE.Uint64(h[8:]) == unique {
			s.held = append(s.held[:i], s.held[i+1:]...)
			return h
		}
	}
	return nil
}

// handle returns the replies to req, in order. Most requests have one.
func (s *fuseServer) handle(req []byte) [][]byte {
	op := fuseLE.Uint32(req[4:])
	unique := fuseLE.Uint64(req[8:])
	nid := fuseLE.Uint64(req[16:])
	uid := fuseLE.Uint32(req[24:])
	gid := fuseLE.Uint32(req[28:])
	body := req[40:]
	one := func(errno int32, payload []byte) [][]byte { return [][]byte{fuseReply(unique, errno, payload)} }
	if op == 36 { // INTERRUPT
		target := fuseLE.Uint64(body)
		switch s.cfg["intr"] {
		case 1:
			return one(38, nil) // ENOSYS
		case 2:
			return one(11, nil) // EAGAIN
		}
		if h := s.takeHeld(target); h != nil {
			return [][]byte{fuseReply(target, 4, nil)} // EINTR
		}
		return nil
	}
	if e, ok := s.errs[op]; ok && e != 0 {
		return one(e, nil)
	}
	n := s.nodes[nid]
	if n == nil && op != 26 {
		return one(2, nil) // ENOENT
	}
	switch op {
	case 26: // INIT
		out := make([]byte, 64)
		flags := uint32(s.cfg["init_flags"]) & fuseLE.Uint32(body[12:])
		fuseLE.PutUint32(out[0:], uint32(s.cfg["init_major"]))
		fuseLE.PutUint32(out[4:], uint32(s.cfg["init_minor"]))
		fuseLE.PutUint32(out[8:], fuseLE.Uint32(body[8:]))
		fuseLE.PutUint32(out[12:], flags)
		fuseLE.PutUint16(out[16:], uint16(s.cfg["init_maxbg"]))
		fuseLE.PutUint16(out[18:], uint16(s.cfg["init_cong"]))
		fuseLE.PutUint32(out[20:], uint32(s.cfg["init_maxwrite"]))
		fuseLE.PutUint32(out[24:], 1)
		fuseLE.PutUint16(out[28:], uint16(s.cfg["init_maxpages"]))
		return one(0, out[:s.cfg["init_len"]])
	case 1: // LOOKUP
		name, _ := fuseCstr(body)
		i := s.kid(n, name)
		if i < 0 {
			return one(2, nil)
		}
		return one(0, s.entry(s.nodes[n.kids[i].id]))
	case 3: // GETATTR
		return one(0, s.attrOut(n))
	case 4: // SETATTR
		valid := fuseLE.Uint32(body[0:])
		if valid&1 != 0 { // FATTR_MODE
			n.mode = n.mode&0o170000 | fuseLE.Uint32(body[68:])&0o7777
		}
		if valid&2 != 0 {
			n.uid = fuseLE.Uint32(body[76:])
		}
		if valid&4 != 0 {
			n.gid = fuseLE.Uint32(body[80:])
		}
		if valid&8 != 0 { // FATTR_SIZE
			size := fuseLE.Uint64(body[16:])
			d := make([]byte, size)
			copy(d, n.data)
			n.data = d
		}
		s.touch(n)
		if valid&0x30 != 0 { // FATTR_ATIME|FATTR_MTIME
			n.time = fuseLE.Uint64(body[40:])
		}
		return one(0, s.attrOut(n))
	case 5: // READLINK
		return one(0, n.target)
	case 6: // SYMLINK
		name, rest := fuseCstr(body)
		target, _ := fuseCstr(rest)
		c, e := s.mkEntry(n, name, 0o120777, uid, gid)
		if e != 0 {
			return one(e, nil)
		}
		c.target = []byte(target)
		return one(0, s.entry(c))
	case 8: // MKNOD
		mode := fuseLE.Uint32(body[0:])
		umask := fuseLE.Uint32(body[8:])
		name, _ := fuseCstr(body[16:])
		c, e := s.mkEntry(n, name, mode&^umask, uid, gid)
		if e != 0 {
			return one(e, nil)
		}
		c.rdev = fuseLE.Uint32(body[4:])
		return one(0, s.entry(c))
	case 9: // MKDIR
		mode := fuseLE.Uint32(body[0:])
		umask := fuseLE.Uint32(body[4:])
		name, _ := fuseCstr(body[8:])
		c, e := s.mkEntry(n, name, 0o40000|mode&^umask&0o7777, uid, gid)
		if e != 0 {
			return one(e, nil)
		}
		return one(0, s.entry(c))
	case 10, 11: // UNLINK, RMDIR
		name, _ := fuseCstr(body)
		i := s.kid(n, name)
		if i < 0 {
			return one(2, nil)
		}
		c := s.nodes[n.kids[i].id]
		isDir := c.mode&0o170000 == 0o040000
		if op == 11 && !isDir {
			return one(20, nil) // ENOTDIR
		}
		if op == 10 && isDir {
			return one(21, nil) // EISDIR
		}
		if op == 11 && len(c.kids) > 0 {
			return one(39, nil) // ENOTEMPTY
		}
		n.kids = append(n.kids[:i], n.kids[i+1:]...)
		if isDir {
			n.nlink--
			c.nlink = 0
		} else {
			c.nlink--
		}
		s.touch(n)
		return one(0, nil)
	case 12: // RENAME
		newdir := s.nodes[fuseLE.Uint64(body)]
		oldname, rest := fuseCstr(body[8:])
		newname, _ := fuseCstr(rest)
		i := s.kid(n, oldname)
		if i < 0 || newdir == nil {
			return one(2, nil)
		}
		id := n.kids[i].id
		n.kids = append(n.kids[:i], n.kids[i+1:]...)
		if j := s.kid(newdir, newname); j >= 0 {
			s.nodes[newdir.kids[j].id].nlink--
			newdir.kids = append(newdir.kids[:j], newdir.kids[j+1:]...)
		}
		s.addKid(newdir, newname, s.nodes[id])
		s.touch(n)
		return one(0, nil)
	case 13: // LINK
		old := s.nodes[fuseLE.Uint64(body)]
		name, _ := fuseCstr(body[8:])
		if old == nil {
			return one(2, nil)
		}
		if s.kid(n, name) >= 0 {
			return one(17, nil)
		}
		old.nlink++
		s.addKid(n, name, old)
		return one(0, s.entry(old))
	case 14, 27: // OPEN, OPENDIR
		if fuseLE.Uint32(body[0:])&0o1000 != 0 { // O_TRUNC
			n.data = nil
			s.touch(n)
		}
		fh := s.nextFh
		s.nextFh++
		s.fhs[fh] = n.id
		out := make([]byte, 16)
		fuseLE.PutUint64(out[0:], fh)
		fuseLE.PutUint32(out[8:], uint32(s.cfg["open_flags"]))
		return one(0, out)
	case 15: // READ
		off := fuseLE.Uint64(body[8:])
		size := uint64(fuseLE.Uint32(body[16:]))
		if m := s.cfg["readmax"]; m != 0 && size > m {
			size = m
		}
		if off >= uint64(len(n.data)) {
			return one(0, nil)
		}
		end := min(off+size, uint64(len(n.data)))
		return one(0, n.data[off:end])
	case 16: // WRITE
		off := fuseLE.Uint64(body[8:])
		size := uint64(fuseLE.Uint32(body[16:]))
		data := body[40:]
		if w := s.cfg["wshort"]; w != 0 && size > w {
			size = w
		}
		if end := off + size; end > uint64(len(n.data)) {
			d := make([]byte, end)
			copy(d, n.data)
			n.data = d
		}
		copy(n.data[off:], data[:size])
		s.touch(n)
		out := make([]byte, 8)
		fuseLE.PutUint32(out[0:], uint32(size))
		return one(0, out)
	case 17: // STATFS
		out := make([]byte, 80)
		fuseLE.PutUint64(out[0:], 1000)
		fuseLE.PutUint64(out[8:], 600)
		fuseLE.PutUint64(out[16:], 500)
		fuseLE.PutUint64(out[24:], 100)
		fuseLE.PutUint64(out[32:], 90)
		fuseLE.PutUint32(out[40:], 4096)
		fuseLE.PutUint32(out[44:], 255)
		fuseLE.PutUint32(out[48:], 4096)
		return one(0, out)
	case 18, 29: // RELEASE, RELEASEDIR
		delete(s.fhs, fuseLE.Uint64(body))
		return one(0, nil)
	case 20, 25, 34: // FSYNC, FLUSH, ACCESS
		return one(0, nil)
	case 21: // SETXATTR
		size := fuseLE.Uint32(body[0:])
		flags := fuseLE.Uint32(body[4:])
		name, rest := fuseCstr(body[8:])
		value := append([]byte(nil), rest[:size]...)
		for i, x := range n.xattrs {
			if x.name == name {
				if flags&1 != 0 { // XATTR_CREATE
					return one(17, nil)
				}
				n.xattrs[i].value = value
				return one(0, nil)
			}
		}
		if flags&2 != 0 { // XATTR_REPLACE
			return one(61, nil) // ENODATA
		}
		n.xattrs = append(n.xattrs, fuseSrvXattr{name: name, value: value})
		return one(0, nil)
	case 22: // GETXATTR
		size := fuseLE.Uint32(body[0:])
		name, _ := fuseCstr(body[8:])
		for _, x := range n.xattrs {
			if x.name == name {
				if size == 0 {
					out := make([]byte, 8)
					fuseLE.PutUint32(out[0:], uint32(len(x.value)))
					return one(0, out)
				}
				if uint32(len(x.value)) > size {
					return one(34, nil) // ERANGE
				}
				return one(0, x.value)
			}
		}
		return one(61, nil)
	case 23: // LISTXATTR
		size := fuseLE.Uint32(body[0:])
		var list []byte
		for _, x := range n.xattrs {
			list = append(list, x.name...)
			list = append(list, 0)
		}
		if size == 0 {
			out := make([]byte, 8)
			fuseLE.PutUint32(out[0:], uint32(len(list)))
			return one(0, out)
		}
		if uint32(len(list)) > size {
			return one(34, nil)
		}
		return one(0, list)
	case 24: // REMOVEXATTR
		name, _ := fuseCstr(body)
		for i, x := range n.xattrs {
			if x.name == name {
				n.xattrs = append(n.xattrs[:i], n.xattrs[i+1:]...)
				return one(0, nil)
			}
		}
		return one(61, nil)
	case 28: // READDIR
		off := fuseLE.Uint64(body[8:])
		size := uint64(fuseLE.Uint32(body[16:]))
		var out []byte
		for i := off; i < uint64(len(n.kids)); i++ {
			k := n.kids[i]
			rec := (24 + len(k.name) + 7) &^ 7
			if uint64(len(out)+rec) > size {
				break
			}
			d := make([]byte, rec)
			fuseLE.PutUint64(d[0:], k.id)
			fuseLE.PutUint64(d[8:], i+1)
			fuseLE.PutUint32(d[16:], uint32(len(k.name)))
			fuseLE.PutUint32(d[20:], s.nodes[k.id].mode>>12)
			copy(d[24:], k.name)
			out = append(out, d...)
		}
		return one(0, out)
	case 35: // CREATE
		flags := fuseLE.Uint32(body[0:])
		mode := fuseLE.Uint32(body[4:])
		umask := fuseLE.Uint32(body[8:])
		name, _ := fuseCstr(body[16:])
		if i := s.kid(n, name); i >= 0 {
			if flags&0o200 != 0 { // O_EXCL
				return one(17, nil)
			}
		}
		c, e := s.mkEntry(n, name, mode&^umask, uid, gid)
		if e != 0 {
			return one(e, nil)
		}
		fh := s.nextFh
		s.nextFh++
		s.fhs[fh] = c.id
		out := s.entry(c)
		o := make([]byte, 16)
		fuseLE.PutUint64(o[0:], fh)
		fuseLE.PutUint32(o[8:], uint32(s.cfg["open_flags"]))
		return one(0, append(out, o...))
	case 43: // FALLOCATE
		off := fuseLE.Uint64(body[8:])
		length := fuseLE.Uint64(body[16:])
		mode := fuseLE.Uint32(body[24:])
		if end := off + length; mode&1 == 0 && end > uint64(len(n.data)) {
			d := make([]byte, end)
			copy(d, n.data)
			n.data = d
		}
		s.touch(n)
		return one(0, nil)
	}
	return one(38, nil) // ENOSYS
}

// config sets a knob: a name from fuseServerDefaults, "err OPCODE ERRNO"
// error injection, or "gen NODE" to bump a node's generation.
func (s *fuseServer) config(fs []string, n func(int) uint64) string {
	switch fs[1] {
	case "err":
		s.errs[uint32(n(2))] = int32(n(3))
	case "gen":
		s.nodes[n(2)].gen++
	case "hold":
		s.hold = int(n(2))
	default:
		if _, ok := fuseServerDefaults[fs[1]]; !ok {
			return "unknown " + fs[1]
		}
		s.cfg[fs[1]] = n(2)
	}
	return "ok"
}

// summary lists the nodes for the golden.
func (s *fuseServer) summary() string {
	ids := make([]uint64, 0, len(s.nodes))
	for id := range s.nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var parts []string
	for _, id := range ids {
		n := s.nodes[id]
		var kids []string
		for _, k := range n.kids {
			kids = append(kids, fmt.Sprintf("%s:%d", k.name, k.id))
		}
		parts = append(parts, fmt.Sprintf("%d:%o:%d:%d[%s]", id, n.mode, n.nlink, len(n.data), strings.Join(kids, ",")))
	}
	return strings.Join(parts, " ")
}
