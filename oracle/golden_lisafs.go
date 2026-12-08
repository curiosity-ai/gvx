package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
)

func init() { registerGolden("lisafs", goldenLisafs) }

// lisafsMsg is the method set every lisafs message has.
type lisafsMsg interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
	CheckedUnmarshal([]byte) ([]byte, bool)
}

// lisafsFixed is implemented by the go_marshal fixed-layout messages.
type lisafsFixed interface {
	lisafsMsg
	MarshalUnsafe([]byte) []byte
}

// lisafsType is one message type: a constructor for an empty value and a
// generator for valid encodings (nil for fixed types, which take random
// bytes of their size).
type lisafsType struct {
	name string
	new  func() lisafsMsg
	gen  func(r *rand.Rand) lisafsMsg
}

func lisafsStr(r *rand.Rand) string {
	b := make([]byte, r.IntN(12))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return string(b)
}

func lisafsStrs(r *rand.Rand) lisafs.StringArray {
	s := make(lisafs.StringArray, r.IntN(4))
	for i := range s {
		s[i] = lisafsStr(r)
	}
	return s
}

// lisafsFill sets a fixed-layout value from random bytes, padding included.
func lisafsFill[T any, P interface {
	*T
	SizeBytes() int
	UnmarshalUnsafe([]byte) []byte
}](r *rand.Rand) T {
	var v T
	b := make([]byte, P(&v).SizeBytes())
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	P(&v).UnmarshalUnsafe(b)
	return v
}

func lisafsInodes(r *rand.Rand) []lisafs.Inode {
	v := make([]lisafs.Inode, r.IntN(3))
	for i := range v {
		v[i] = lisafsFill[lisafs.Inode](r)
	}
	return v
}

func lisafsFDs(r *rand.Rand) lisafs.FdArray {
	v := make(lisafs.FdArray, r.IntN(4))
	for i := range v {
		v[i] = lisafs.FDID(r.Uint64())
	}
	return v
}

func lisafsCreate(r *rand.Rand, dirFD *lisafs.FDID, uid *lisafs.UID, gid *lisafs.GID, mode *linux.FileMode) {
	*dirFD, *uid, *gid, *mode = lisafs.FDID(r.Uint64()), lisafs.UID(r.Uint32()), lisafs.GID(r.Uint32()), linux.FileMode(r.Uint32())
}

func lisafsFixedType[T any, P interface {
	*T
	lisafsFixed
}](name string) lisafsType {
	return lisafsType{name: name, new: func() lisafsMsg { return P(new(T)) }}
}

func lisafsTypes() []lisafsType {
	return []lisafsType{
		lisafsFixedType[lisafs.Statx]("Statx"),
		lisafsFixedType[lisafs.ChannelResp]("ChannelResp"),
		lisafsFixedType[lisafs.StatReq]("StatReq"),
		lisafsFixedType[lisafs.SetStatReq]("SetStatReq"),
		lisafsFixedType[lisafs.SetStatResp]("SetStatResp"),
		lisafsFixedType[lisafs.OpenAtReq]("OpenAtReq"),
		lisafsFixedType[lisafs.OpenAtResp]("OpenAtResp"),
		lisafsFixedType[lisafs.OpenCreateAtResp]("OpenCreateAtResp"),
		lisafsFixedType[lisafs.PReadReq]("PReadReq"),
		lisafsFixedType[lisafs.PWriteResp]("PWriteResp"),
		lisafsFixedType[lisafs.MkdirAtResp]("MkdirAtResp"),
		lisafsFixedType[lisafs.MknodAtResp]("MknodAtResp"),
		lisafsFixedType[lisafs.SymlinkAtResp]("SymlinkAtResp"),
		lisafsFixedType[lisafs.LinkAtResp]("LinkAtResp"),
		lisafsFixedType[lisafs.FStatFSReq]("FStatFSReq"),
		lisafsFixedType[lisafs.StatFS]("StatFS"),
		lisafsFixedType[lisafs.FAllocateReq]("FAllocateReq"),
		lisafsFixedType[lisafs.ReadLinkAtReq]("ReadLinkAtReq"),
		lisafsFixedType[lisafs.FlushReq]("FlushReq"),
		lisafsFixedType[lisafs.ConnectReq]("ConnectReq"),
		lisafsFixedType[lisafs.ConnectWithCredsReq]("ConnectWithCredsReq"),
		lisafsFixedType[lisafs.BindAtResp]("BindAtResp"),
		lisafsFixedType[lisafs.ListenReq]("ListenReq"),
		lisafsFixedType[lisafs.AcceptReq]("AcceptReq"),
		lisafsFixedType[lisafs.Getdents64Req]("Getdents64Req"),
		lisafsFixedType[lisafs.FListXattrReq]("FListXattrReq"),
		{"EmptyMessage", func() lisafsMsg { return &lisafs.EmptyMessage{} }, nil},
		{"SizedString", func() lisafsMsg { return new(lisafs.SizedString) }, func(r *rand.Rand) lisafsMsg {
			s := lisafs.SizedString(lisafsStr(r))
			return &s
		}},
		{"StringArray", func() lisafsMsg { return new(lisafs.StringArray) }, func(r *rand.Rand) lisafsMsg {
			s := lisafsStrs(r)
			return &s
		}},
		{"FdArray", func() lisafsMsg { return new(lisafs.FdArray) }, func(r *rand.Rand) lisafsMsg {
			s := lisafsFDs(r)
			return &s
		}},
		{"GIDArray", func() lisafsMsg { return new(lisafs.GIDArray) }, func(r *rand.Rand) lisafsMsg {
			s := make(lisafs.GIDArray, r.IntN(4))
			for i := range s {
				s[i] = lisafs.GID(r.Uint32())
			}
			return &s
		}},
		{"MountResp", func() lisafsMsg { return &lisafs.MountResp{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.MountResp{Root: lisafsFill[lisafs.Inode](r), MaxMessageSize: primitive.Uint32(r.Uint32())}
			for i := r.IntN(5); i > 0; i-- {
				m.SupportedMs = append(m.SupportedMs, lisafs.MID(r.IntN(40)))
			}
			return m
		}},
		{"WalkReq", func() lisafsMsg { return &lisafs.WalkReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.WalkReq{DirFD: lisafs.FDID(r.Uint64()), Path: lisafsStrs(r)}
		}},
		{"WalkResp", func() lisafsMsg { return &lisafs.WalkResp{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.WalkResp{Status: lisafs.WalkStatus(r.IntN(4)), Inodes: lisafsInodes(r)}
		}},
		{"WalkStatResp", func() lisafsMsg { return &lisafs.WalkStatResp{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.WalkStatResp{}
			for i := r.IntN(3); i > 0; i-- {
				m.Stats = append(m.Stats, lisafsFill[lisafs.Statx](r))
			}
			return m
		}},
		{"OpenCreateAtReq", func() lisafsMsg { return &lisafs.OpenCreateAtReq{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.OpenCreateAtReq{Flags: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
			lisafsCreate(r, &m.DirFD, &m.UID, &m.GID, &m.Mode)
			return m
		}},
		{"CloseReq", func() lisafsMsg { return &lisafs.CloseReq{} }, func(r *rand.Rand) lisafsMsg { return &lisafs.CloseReq{FDs: lisafsFDs(r)} }},
		{"FsyncReq", func() lisafsMsg { return &lisafs.FsyncReq{} }, func(r *rand.Rand) lisafsMsg { return &lisafs.FsyncReq{FDs: lisafsFDs(r)} }},
		{"PReadResp", func() lisafsMsg { return &lisafs.PReadResp{Buf: make([]byte, 64)} }, func(r *rand.Rand) lisafsMsg {
			b := []byte(lisafsStr(r))
			return &lisafs.PReadResp{NumBytes: primitive.Uint64(len(b)), Buf: b}
		}},
		{"PWriteReq", func() lisafsMsg { return &lisafs.PWriteReq{} }, func(r *rand.Rand) lisafsMsg {
			b := []byte(lisafsStr(r))
			return &lisafs.PWriteReq{Offset: primitive.Uint64(r.Uint64()), FD: lisafs.FDID(r.Uint64()), NumBytes: primitive.Uint32(len(b)), Buf: b}
		}},
		{"MkdirAtReq", func() lisafsMsg { return &lisafs.MkdirAtReq{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.MkdirAtReq{Name: lisafs.SizedString(lisafsStr(r))}
			lisafsCreate(r, &m.DirFD, &m.UID, &m.GID, &m.Mode)
			return m
		}},
		{"MknodAtReq", func() lisafsMsg { return &lisafs.MknodAtReq{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.MknodAtReq{Minor: primitive.Uint32(r.Uint32()), Major: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
			lisafsCreate(r, &m.DirFD, &m.UID, &m.GID, &m.Mode)
			return m
		}},
		{"SymlinkAtReq", func() lisafsMsg { return &lisafs.SymlinkAtReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.SymlinkAtReq{DirFD: lisafs.FDID(r.Uint64()), UID: lisafs.UID(r.Uint32()), GID: lisafs.GID(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r)), Target: lisafs.SizedString(lisafsStr(r))}
		}},
		{"LinkAtReq", func() lisafsMsg { return &lisafs.LinkAtReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.LinkAtReq{DirFD: lisafs.FDID(r.Uint64()), Target: lisafs.FDID(r.Uint64()), Name: lisafs.SizedString(lisafsStr(r))}
		}},
		{"ReadLinkAtResp", func() lisafsMsg { return &lisafs.ReadLinkAtResp{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.ReadLinkAtResp{Target: lisafs.SizedString(lisafsStr(r))}
		}},
		{"ConnectWithGroupsReq", func() lisafsMsg { return &lisafs.ConnectWithGroupsReq{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.ConnectWithGroupsReq{ConnectWithCredsReq: lisafsFill[lisafs.ConnectWithCredsReq](r)}
			for i := r.IntN(4); i > 0; i-- {
				m.Groups = append(m.Groups, lisafs.GID(r.Uint32()))
			}
			return m
		}},
		{"BindAtReq", func() lisafsMsg { return &lisafs.BindAtReq{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.BindAtReq{SockType: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
			lisafsCreate(r, &m.DirFD, &m.UID, &m.GID, &m.Mode)
			return m
		}},
		{"AcceptResp", func() lisafsMsg { return &lisafs.AcceptResp{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.AcceptResp{PeerAddr: lisafs.SizedString(lisafsStr(r))}
		}},
		{"UnlinkAtReq", func() lisafsMsg { return &lisafs.UnlinkAtReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.UnlinkAtReq{DirFD: lisafs.FDID(r.Uint64()), Flags: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
		}},
		{"RenameAtReq", func() lisafsMsg { return &lisafs.RenameAtReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.RenameAtReq{OldDir: lisafs.FDID(r.Uint64()), NewDir: lisafs.FDID(r.Uint64()), OldName: lisafs.SizedString(lisafsStr(r)), NewName: lisafs.SizedString(lisafsStr(r))}
		}},
		{"RenameAt2Req", func() lisafsMsg { return &lisafs.RenameAt2Req{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.RenameAt2Req{RenameAtReq: lisafs.RenameAtReq{OldDir: lisafs.FDID(r.Uint64()), NewDir: lisafs.FDID(r.Uint64()), OldName: lisafs.SizedString(lisafsStr(r)), NewName: lisafs.SizedString(lisafsStr(r))}, Flags: primitive.Uint32(r.Uint32())}
		}},
		{"Dirent64", func() lisafsMsg { return &lisafs.Dirent64{} }, func(r *rand.Rand) lisafsMsg { return lisafsDirent(r) }},
		{"Getdents64Resp", func() lisafsMsg { return &lisafs.Getdents64Resp{} }, func(r *rand.Rand) lisafsMsg {
			m := &lisafs.Getdents64Resp{}
			for i := r.IntN(3); i > 0; i-- {
				m.Dirents = append(m.Dirents, *lisafsDirent(r))
			}
			return m
		}},
		{"FGetXattrReq", func() lisafsMsg { return &lisafs.FGetXattrReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.FGetXattrReq{FD: lisafs.FDID(r.Uint64()), BufSize: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
		}},
		{"FGetXattrResp", func() lisafsMsg { return &lisafs.FGetXattrResp{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.FGetXattrResp{Value: lisafs.SizedString(lisafsStr(r))}
		}},
		{"FSetXattrReq", func() lisafsMsg { return &lisafs.FSetXattrReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.FSetXattrReq{FD: lisafs.FDID(r.Uint64()), Flags: primitive.Uint32(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r)), Value: lisafs.SizedString(lisafsStr(r))}
		}},
		{"FRemoveXattrReq", func() lisafsMsg { return &lisafs.FRemoveXattrReq{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.FRemoveXattrReq{FD: lisafs.FDID(r.Uint64()), Name: lisafs.SizedString(lisafsStr(r))}
		}},
		{"FListXattrResp", func() lisafsMsg { return &lisafs.FListXattrResp{} }, func(r *rand.Rand) lisafsMsg {
			return &lisafs.FListXattrResp{Xattrs: lisafsStrs(r)}
		}},
	}
}

func lisafsDirent(r *rand.Rand) *lisafs.Dirent64 {
	return &lisafs.Dirent64{Ino: primitive.Uint64(r.Uint64()), DevMinor: primitive.Uint32(r.Uint32()), DevMajor: primitive.Uint32(r.Uint32()),
		Off: primitive.Uint64(r.Uint64()), Type: primitive.Uint8(r.Uint32()), Name: lisafs.SizedString(lisafsStr(r))}
}

// lisafsMarshal encodes m into a buffer pre-filled with 0xAA, so bytes that
// MarshalBytes skips (padding) stay visible.
func lisafsMarshal(m lisafsMsg, unsafe bool) []byte {
	b := make([]byte, m.SizeBytes())
	for i := range b {
		b[i] = 0xAA
	}
	if unsafe {
		m.(lisafsFixed).MarshalUnsafe(b)
	} else {
		m.MarshalBytes(b)
	}
	return b
}

// goldenLisafs writes messages.txt: for each message type, inputs to
// CheckedUnmarshal and what Go makes of them.
//
//	<type> <input hex> <ok> <consumed> <MarshalBytes hex> [<MarshalUnsafe hex>]
//
// Inputs are valid encodings of random values (or random bytes for fixed
// types), every truncation of a few of them, and the same with trailing
// bytes. The re-marshalled forms use a 0xAA-filled buffer.
func goldenLisafs(dir string) error {
	if err := lisafsMessages(dir); err != nil {
		return err
	}
	// The conversation runs in a fresh go test process; see
	// lisafs_golden_test.go.
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenLisafs(Server)?$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_LISAFS="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

func lisafsMessages(dir string) error {
	r := rand.New(rand.NewPCG(61, 62))
	return createText(filepath.Join(dir, "messages.txt"), func(w *bufio.Writer) {
		for _, t := range lisafsTypes() {
			var inputs [][]byte
			for i := 0; i < 12; i++ {
				var enc []byte
				if t.gen == nil {
					enc = make([]byte, t.new().SizeBytes())
					for j := range enc {
						enc[j] = byte(r.Uint32())
					}
				} else {
					enc = lisafsMarshal(t.gen(r), false)
				}
				inputs = append(inputs, enc)
				if i < 1 {
					for k := 0; k < len(enc); k++ {
						inputs = append(inputs, enc[:k])
					}
					inputs = append(inputs, append(append([]byte{}, enc...), 1, 2, 3))
				}
			}
			for _, in := range inputs {
				m := t.new()
				rest, ok := m.CheckedUnmarshal(in)
				line := fmt.Sprintf("%s %s %v %d", t.name, hex.EncodeToString(in), ok, len(in)-len(rest))
				if ok {
					line += " " + hex.EncodeToString(lisafsMarshal(m, false))
					if t.gen == nil && t.name != "EmptyMessage" {
						line += " " + hex.EncodeToString(lisafsMarshal(m, true))
					}
				}
				fmt.Fprintln(w, line)
			}
		}
	})
}
