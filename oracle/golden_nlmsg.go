package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/state/checkpointfiles"
)

func init() {
	registerGolden("nlmsg", goldenNlmsg)
	registerGolden("checkpointfiles", goldenCheckpointfiles)
}

// nlmsgHex is hex.EncodeToString with "-" for no bytes.
func nlmsgHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func nlmsgHdr(h linux.NetlinkMessageHeader) string {
	return fmt.Sprintf("%d %d %d %d %d", h.Length, h.Type, h.Flags, h.Seq, h.PortID)
}

// goldenNlmsg writes the nlmsg vectors:
//
//	build.txt   message construction scripts and their finalized bytes
//	parse.txt   ParseMessage, GetData, ParseFirst, and Parse over built and corrupted buffers
//	views.txt   BytesView conversions, Extract, Retrieve, PeekHeader, and byte order helpers
func goldenNlmsg(dir string) error {
	r := rand.New(rand.NewPCG(71, 72))
	var built [][]byte
	err := createText(filepath.Join(dir, "build.txt"), func(w *bufio.Writer) {
		randBytes := func(n int) []byte {
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			return b
		}
		// attrOps runs random attribute ops through the given functions.
		type sink struct {
			attr   func(t uint16, v marshal.Marshallable)
			str    func(t uint16, s string)
			prefix string
		}
		attrOps := func(s sink, n int) {
			for i := 0; i < n; i++ {
				t := uint16(r.IntN(40))
				switch r.IntN(6) {
				case 0:
					v := uint8(r.Uint32())
					s.attr(t, nlmsg.PutU8(v))
					fmt.Fprintf(w, "%sa8 %d %d\n", s.prefix, t, v)
				case 1:
					v := uint16(r.Uint32())
					s.attr(t, nlmsg.PutU16(v))
					fmt.Fprintf(w, "%sa16 %d %d\n", s.prefix, t, v)
				case 2:
					v := r.Uint32()
					s.attr(t, nlmsg.PutU32(v))
					fmt.Fprintf(w, "%sa32 %d %d\n", s.prefix, t, v)
				case 3:
					v := r.Uint64()
					s.attr(t, nlmsg.PutU64(v))
					fmt.Fprintf(w, "%sa64 %d %d\n", s.prefix, t, v)
				case 4:
					b := randBytes(r.IntN(13))
					s.attr(t, primitive.AsByteSlice(b))
					fmt.Fprintf(w, "%sab %d %s\n", s.prefix, t, nlmsgHex(b))
				default:
					b := randBytes(r.IntN(11))
					s.str(t, string(b))
					fmt.Fprintf(w, "%sas %d %s\n", s.prefix, t, nlmsgHex(b))
				}
			}
		}
		fill := func(m *nlmsg.Message) {
			if r.IntN(3) > 0 {
				var info linux.InterfaceInfoMessage
				info.UnmarshalBytes(randBytes(info.SizeBytes()))
				m.Put(&info)
				fmt.Fprintf(w, "P %s\n", hex.EncodeToString(marshal.Marshal(&info)))
			}
			attrOps(sink{func(t uint16, v marshal.Marshallable) { m.PutAttr(t, v) }, m.PutAttrString, ""}, r.IntN(6))
			for k := r.IntN(3); k > 0; k-- {
				var nested nlmsg.NestedAttr
				attrOps(sink{func(t uint16, v marshal.Marshallable) { nested.PutAttr(t, v) }, nested.PutAttrString, "n"}, r.IntN(4))
				t := uint16(r.IntN(40))
				m.PutNestedAttr(t, nested)
				fmt.Fprintf(w, "N %d\n", t)
			}
		}
		randHdr := func() linux.NetlinkMessageHeader {
			return linux.NetlinkMessageHeader{Length: r.Uint32(), Type: uint16(r.IntN(100)), Flags: uint16(r.Uint32()), Seq: r.Uint32(), PortID: r.Uint32()}
		}
		for i := 0; i < 400; i++ {
			fmt.Fprintln(w, "case")
			if i%3 != 2 {
				h := randHdr()
				fmt.Fprintf(w, "M %s\n", nlmsgHdr(h))
				m := nlmsg.NewMessage(h)
				fill(m)
				out := m.Finalize()
				fmt.Fprintf(w, "Z %s %s\n", nlmsgHdr(m.Header()), nlmsgHex(out))
				built = append(built, out)
				continue
			}
			ms := nlmsg.NewMessageSet(int32(r.Uint32()), r.Uint32())
			ms.Multi = r.IntN(2) == 0
			fmt.Fprintf(w, "S %d %d %t\n", ms.PortID, ms.Seq, ms.Multi)
			for k := 1 + r.IntN(3); k > 0; k-- {
				h := randHdr()
				fmt.Fprintf(w, "A %s\n", nlmsgHdr(h))
				fill(ms.AddMessage(h))
			}
			var all []byte
			for _, m := range ms.Messages {
				out := m.Finalize()
				fmt.Fprintf(w, "Z %s %s\n", nlmsgHdr(m.Header()), nlmsgHex(out))
				all = append(all, out...)
			}
			built = append(built, all)
		}
		// Size limits: PutAttr panics past math.MaxUint16; PutAttrString wraps.
		for _, n := range []int{65530, 65531, 65532, 70000} {
			fmt.Fprintln(w, "case")
			func() {
				defer func() {
					if p := recover(); p != nil {
						fmt.Fprintf(w, "X %d panic %v\n", n, p)
					}
				}()
				m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: 1})
				m.PutAttr(7, primitive.AsByteSlice(make([]byte, n)))
				sum := sha256.Sum256(m.Finalize())
				fmt.Fprintf(w, "X %d ok %s\n", n, hex.EncodeToString(sum[:]))
			}()
			m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: 2})
			m.PutAttrString(9, strings.Repeat("x", n))
			sum := sha256.Sum256(m.Finalize())
			fmt.Fprintf(w, "Y %d %s\n", n, hex.EncodeToString(sum[:]))
		}
	})
	if err != nil {
		return err
	}

	err = createText(filepath.Join(dir, "parse.txt"), func(w *bufio.Writer) {
		for i := 0; i < 500; i++ {
			var buf []byte
			switch {
			case i < len(built):
				buf = append(buf, built[i]...)
			default:
				buf = append(buf, built[r.IntN(len(built))]...)
				buf = append(buf, built[r.IntN(len(built))]...)
			}
			switch r.IntN(5) {
			case 0:
				buf = buf[:r.IntN(len(buf)+1)]
			case 1:
				if len(buf) > 0 {
					buf[r.IntN(len(buf))] = byte(r.Uint32())
				}
			case 2:
				if len(buf) >= 4 {
					// Corrupt the first header length.
					buf[0], buf[1] = byte(r.IntN(40)), 0
					buf[2], buf[3] = 0, 0
				}
			}
			fmt.Fprintf(w, "buf %s\n", nlmsgHex(buf))
			rest := buf
			for len(rest) > 0 {
				m, next, ok := nlmsg.ParseMessage(rest)
				if !ok {
					fmt.Fprintln(w, "pm fail")
					break
				}
				fmt.Fprintf(w, "pm ok %s %s %s\n", nlmsgHdr(m.Header()), nlmsgHex(m.Buffer()), nlmsgHex(next))
				rest = next
				var info linux.InterfaceInfoMessage
				attrs, ok := m.GetData(&info)
				if !ok {
					fmt.Fprintln(w, "gd fail")
				} else {
					fmt.Fprintf(w, "gd ok %s %s\n", hex.EncodeToString(marshal.Marshal(&info)), nlmsgHex(attrs))
				}
				var one primitive.Uint8
				attrs1, ok := m.GetData(&one)
				if !ok {
					fmt.Fprintln(w, "g1 fail")
				} else {
					fmt.Fprintf(w, "g1 ok %d %s\n", one, nlmsgHex(attrs1))
				}
				if attrs == nil {
					continue
				}
				v := attrs
				for !v.Empty() {
					hdr, value, next, ok := v.ParseFirst()
					if !ok {
						fmt.Fprintln(w, "pf fail")
						break
					}
					fmt.Fprintf(w, "pf ok %d %d %s %s\n", hdr.Length, hdr.Type, nlmsgHex(value), nlmsgHex(next))
					v = next
				}
				parsed, ok := attrs.Parse()
				if !ok {
					fmt.Fprintln(w, "pa fail")
					continue
				}
				var keys []int
				for k := range parsed {
					keys = append(keys, int(k))
				}
				sort.Ints(keys)
				var parts []string
				for _, k := range keys {
					parts = append(parts, fmt.Sprintf("%d=%s", k, nlmsgHex(parsed[uint16(k)])))
				}
				if parts == nil {
					parts = []string{"-"}
				}
				fmt.Fprintf(w, "pa ok %s\n", strings.Join(parts, ","))
			}
		}
	})
	if err != nil {
		return err
	}

	return createText(filepath.Join(dir, "views.txt"), func(w *bufio.Writer) {
		opt := func(v any, ok bool) string {
			if !ok {
				return "-"
			}
			return fmt.Sprint(v)
		}
		for i := 0; i < 400; i++ {
			b := make([]byte, r.IntN(10))
			for j := range b {
				b[j] = byte(r.Uint32())
			}
			if i%7 == 0 && len(b) > 0 {
				b[len(b)-1] = 0
			}
			v := nlmsg.BytesView(b)
			u8, ok8 := v.Uint8()
			u16, ok16 := v.Uint16()
			u32, ok32 := v.Uint32()
			u64, ok64 := v.Uint64()
			i8, oki8 := v.Int8()
			i16, oki16 := v.Int16()
			i32, oki32 := v.Int32()
			i64, oki64 := v.Int64()
			fmt.Fprintf(w, "v %s %s %s %s %s %s %s %s %s %s\n", nlmsgHex(b), nlmsgHex([]byte(v.String())),
				opt(u8, ok8), opt(u16, ok16), opt(u32, ok32), opt(u64, ok64), opt(i8, oki8), opt(i16, oki16), opt(i32, oki32), opt(i64, oki64))
			n := r.IntN(12) - 1
			rv := nlmsg.BytesView(b)
			got, ok := rv.Retrieve(n)
			fmt.Fprintf(w, "r %s %d %t %s\n", nlmsgHex(b), n, ok, nlmsgHex(got))
			ev := nlmsg.BytesView(b)
			got, ok = ev.Extract(n)
			fmt.Fprintf(w, "x %s %d %t %s %s\n", nlmsgHex(b), n, ok, nlmsgHex(got), nlmsgHex(ev))
		}
		for i := 0; i < 50; i++ {
			b := make([]byte, 12+r.IntN(8))
			for j := range b {
				b[j] = byte(r.Uint32())
			}
			h, ok := nlmsg.PeekHeader(b)
			fmt.Fprintf(w, "h %s %t %s\n", nlmsgHex(b), ok, nlmsgHdr(h))
		}
		for i := 0; i < 100; i++ {
			x := r.Uint64()
			fmt.Fprintf(w, "o %d %d %d %d %d %d %d\n", x,
				nlmsg.NetToHostU16(uint16(x)), nlmsg.NetToHostU32(uint32(x)), nlmsg.NetToHostU64(x),
				nlmsg.HostToNetU16(uint16(x)), nlmsg.HostToNetU32(uint32(x)), nlmsg.HostToNetU64(x))
		}
	})
}

// goldenCheckpointfiles writes vectors.txt with hex fields ("-" for empty):
//
//	c <name> <value>              exported constants
//	p <prefix> <name> <result>    PrefixFileName
func goldenCheckpointfiles(dir string) error {
	h := func(s string) string { return nlmsgHex([]byte(s)) }
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, c := range [][2]string{
			{"PagesMetadataFileName", checkpointfiles.PagesMetadataFileName},
			{"PagesFileName", checkpointfiles.PagesFileName},
			{"StateFileName", checkpointfiles.StateFileName},
			{"FSCheckpointDir", checkpointfiles.FSCheckpointDir},
			{"FSCheckpointManifestFileName", checkpointfiles.FSCheckpointManifestFileName},
			{"FSCheckpointMultiTarFileName", checkpointfiles.FSCheckpointMultiTarFileName},
		} {
			fmt.Fprintf(w, "c %s %s\n", c[0], h(c[1]))
		}
		prefixes := []string{"", "/", "a", "a/", "dir/sub/", "x_", "/abs/path", "with space/", "\xff\xfe", "trailing//"}
		names := []string{"", "pages.img", "checkpoint.img", "x"}
		for _, p := range prefixes {
			for _, n := range names {
				fmt.Fprintf(w, "p %s %s %s\n", h(p), h(n), h(checkpointfiles.PrefixFileName(p, n)))
			}
		}
	})
}
