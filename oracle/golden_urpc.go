package main

// Golden data for pkg/unet and pkg/urpc.
//
// cmsg.txt holds control-message layouts from internal/xsys/unix as unet
// uses them. calls.txt records the bytes a real urpc.Client and urpc.Server
// exchange through a recording relay, raw requests sent to a real server,
// and raw replies fed to a real client.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

func init() {
	registerGolden("urpc", goldenUrpc)
}

// UrpcInner is a nested argument struct.
type UrpcInner struct {
	A int
	B string
}

// UrpcArg is the argument and result type of UrpcSvc. The C# tests mirror it.
type UrpcArg struct {
	urpc.FilePayload
	Name   string
	Count  int
	Data   []byte
	Tags   []string
	Ratio  float64
	Small  float32
	Inner  *UrpcInner
	Big    uint64
	Neg    int64
	Flag   bool
	Tagged string `json:"tagged_name"`
	Omit   string `json:"omit,omitempty"`
}

// UrpcSvc is the registered receiver. Method names become "UrpcSvc.<Name>".
type UrpcSvc struct{}

// Echo copies arg into res and adds 1000 per received file to Count.
func (UrpcSvc) Echo(arg *UrpcArg, res *UrpcArg) error {
	*res = *arg
	res.Files = nil
	res.Count += 1000 * len(arg.Files)
	return nil
}

// Fail returns an error naming arg.Name.
func (UrpcSvc) Fail(arg *UrpcArg, res *UrpcArg) error {
	return errors.New("fail: " + arg.Name)
}

// Files returns arg.Count files.
func (UrpcSvc) Files(arg *UrpcArg, res *UrpcArg) error {
	res.Name = "files"
	for i := 0; i < arg.Count; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return err
		}
		res.Files = append(res.Files, f)
	}
	return nil
}

// Stop implements urpc.Stopper.
func (UrpcSvc) Stop() {}

func urpcHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", b)
}

// urpcErr renders an error as "-" for nil, else hex of "R" (RemoteError) or
// "E" (any other error) followed by the message.
func urpcErr(err error) string {
	if err == nil {
		return "-"
	}
	var re urpc.RemoteError
	if errors.As(err, &re) {
		return urpcHex([]byte("R" + err.Error()))
	}
	return urpcHex([]byte("E" + err.Error()))
}

func goldenUrpc(dir string) error {
	if err := urpcCmsg(filepath.Join(dir, "cmsg.txt")); err != nil {
		return err
	}
	return urpcCalls(filepath.Join(dir, "calls.txt"))
}

// urpcCmsg writes:
//
//	space <bytes> <EnableFDs(bytes/4) length, CmsgSpace(bytes)>
//	rights <fd,...> <PackFDs hex>
//	extract <control hex> <fd,... or -> <error or ->
func urpcCmsg(path string) error {
	return createText(path, func(w *bufio.Writer) {
		// EnableFDs sizes the buffer with CmsgSpace(4*n).
		for _, n := range []int{0, 1, 2, 3, 4, 5, 16, 127, 128} {
			var cm unet.ControlMessage
			cm.EnableFDs(n)
			fmt.Fprintf(w, "space %d %d\n", 4*n, len(cm))
		}
		sets := [][]int{{}, {0}, {3}, {3, 4}, {5, 6, 7}, {-1, 9}, {1, 2, 3, 4, 5, 6, 7, 8, 9}}
		for _, fds := range sets {
			var s []string
			for _, fd := range fds {
				s = append(s, fmt.Sprint(fd))
			}
			name := strings.Join(s, ",")
			if name == "" {
				name = "-"
			}
			var cm unet.ControlMessage
			cm.PackFDs(fds...)
			fmt.Fprintf(w, "rights %s %s\n", name, urpcHex(cm))
		}
		hdr := func(l uint64, level, typ int32, data ...byte) []byte {
			b := make([]byte, 16, 16+len(data))
			binary.LittleEndian.PutUint64(b, l)
			binary.LittleEndian.PutUint32(b[8:], uint32(level))
			binary.LittleEndian.PutUint32(b[12:], uint32(typ))
			return append(b, data...)
		}
		pad := func(b []byte) []byte {
			for len(b)%8 != 0 {
				b = append(b, 0)
			}
			return b
		}
		cases := [][]byte{
			nil,
			make([]byte, 8),
			unix.UnixRights(3, 4),
			append(unix.UnixRights(5), unix.UnixRights(6, 7)...),
			unix.UnixRights(-1, 8, -5),
			hdr(15, 1, 1),
			hdr(16, 1, 1),
			hdr(17, 1, 1, 0),
			hdr(100, 1, 1),
			hdr(24, 2, 1, 1, 0, 0, 0, 2, 0, 0, 0),
			hdr(24, 1, 2, 1, 0, 0, 0, 2, 0, 0, 0),
			append(pad(hdr(20, 1, 1, 9, 0, 0, 0)), hdr(24, 1, 3, 1, 0, 0, 0, 2, 0, 0, 0)...),
			append(pad(hdr(20, 1, 1, 9, 0, 0, 0)), hdr(99, 1, 1)...),
			append(pad(hdr(20, 1, 1, 9, 0, 0, 0)), make([]byte, 7)...),
			hdr(21, 1, 1, 1, 0, 0, 0, 2),
			hdr(19, 1, 1, 1, 0, 0),
			hdr(0xffffffffffffffff, 1, 1),
		}
		for _, c := range cases {
			es, fs := "", "-"
			func() {
				defer func() {
					if r := recover(); r != nil {
						es = "panic"
					}
				}()
				cm := unet.ControlMessage(c)
				fds, err := cm.ExtractFDs()
				if err != nil {
					es = err.Error()
					return
				}
				var s []string
				for _, fd := range fds {
					s = append(s, fmt.Sprint(fd))
				}
				if len(s) > 0 {
					fs = strings.Join(s, ",")
				}
			}()
			fmt.Fprintf(w, "extract %s %s %s\n", urpcHex(c), fs, urpcHex([]byte(es)))
		}
	})
}

// urpcRelay copies messages (with fds) from src to dst and records them.
type urpcRelay struct {
	mu   sync.Mutex
	data []byte
	fds  int
}

func (r *urpcRelay) run(src, dst *unet.Socket) {
	buf := make([]byte, 1<<16)
	for {
		rd := src.Reader(true)
		rd.EnableFDs(128)
		n, err := rd.ReadVec([][]byte{buf})
		if err != nil {
			dst.Close()
			return
		}
		fds, err := rd.ExtractFDs()
		if err != nil {
			panic(err)
		}
		r.mu.Lock()
		r.data = append(r.data, buf[:n]...)
		r.fds += len(fds)
		r.mu.Unlock()
		wr := dst.Writer(true)
		if len(fds) > 0 {
			wr.PackFDs(fds...)
		}
		for off := 0; off < n; {
			m, err := wr.WriteVec([][]byte{buf[off:n]})
			if err != nil {
				panic(err)
			}
			wr.UnpackFDs()
			off += m
		}
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
}

func (r *urpcRelay) take() ([]byte, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, n := r.data, r.fds
	r.data, r.fds = nil, 0
	return d, n
}

// urpcArgs returns the argument values for the recorded calls.
func urpcArgs() []UrpcArg {
	strs := []string{
		"", "plain", "<a&b>", "quote\"back\\slash/", "\x00\x01\x1f\x7f", "\b\f\n\r\t", "\u2028\u2029",
		"caf\u00e9 \u2603 \U0001d11e", "\ufffd", "\u00ad\u200b\ufeff", "E E e", "1E+21",
	}
	floats := []float64{0, 1, -1.5, 0.1, 1e20, 1e21, 1.5e21, 1e-6, 1e-7, 1.234e-7, 123456789.123, 5e-324,
		math.MaxFloat64, -1e300, 1e15, 1e16, 12345678901234567890, 0.000001234, 100}
	small := []float32{0, 1, 0.1, 3.4e38, 1e-7, 1e-6, 1.5e21, 16777216, 1e-45, -2.5}
	var out []UrpcArg
	for i, s := range strs {
		out = append(out, UrpcArg{Name: s, Count: i, Tagged: s, Tags: []string{s, "x"}})
	}
	for i, f := range floats {
		out = append(out, UrpcArg{Ratio: f, Small: small[i%len(small)], Count: -i})
	}
	out = append(out,
		UrpcArg{Data: []byte{}, Tags: []string{}, Inner: &UrpcInner{}},
		UrpcArg{Data: []byte{0, 1, 2, 0xff, 0xfe}, Inner: &UrpcInner{A: -7, B: "in<>"}, Big: math.MaxUint64, Neg: math.MinInt64, Flag: true, Omit: "kept"},
		UrpcArg{Data: patternBytes(100, 61), Count: math.MaxInt64, Neg: -1, Big: 1 << 53},
		UrpcArg{Name: "\xff\xfeinvalid", Tagged: "a\xc3", Tags: []string{"\xed\xa0\x80"}},
	)
	return out
}

// urpcRawReply reads the server's reply to a raw request. If the server
// hangs up instead, it waits until the server has closed its end and then
// reads once, so the error is deterministic: EOF when the server consumed
// the whole request, "connection reset by peer" when bytes were left unread.
func urpcRawReply(a *unet.Socket, done chan struct{}) ([]byte, string) {
	var got []byte
	buf := make([]byte, 1<<16)
	for !json.Valid(got) {
		fds := []unix.PollFd{{Fd: int32(a.FD()), Events: unix.POLLIN}}
		// Go's preemption signals can interrupt poll; retry like rawfile does.
		if _, err := unix.Poll(fds, -1); err == unix.EINTR {
			continue
		} else if err != nil {
			panic(err)
		}
		if n, err := unix.IoctlGetInt(a.FD(), unix.SIOCINQ); err != nil || n == 0 {
			// Readable with no data: the server is hanging up.
			<-done
			_, err := a.Read(buf)
			return got, err.Error()
		}
		n, err := a.Read(buf)
		if err != nil {
			panic(err)
		}
		got = append(got, buf[:n]...)
	}
	return got, ""
}

// urpcCalls writes:
//
//	call <method> <request> <request fds> <reply> <reply fds> <client error>
//	raw <request> <reply or -> <hang-up read error or ->
//	client <reply> <client error> <result as JSON>
//
// Client errors are formatted by urpcErr.
func urpcCalls(path string) error {
	srv := urpc.NewServer()
	srv.Register(UrpcSvc{})
	cA, rA, err := unet.SocketPair(false)
	if err != nil {
		return err
	}
	rB, sB, err := unet.SocketPair(false)
	if err != nil {
		return err
	}
	up, down := &urpcRelay{}, &urpcRelay{}
	go up.run(rA, rB)
	go down.run(rB, rA)
	srv.StartHandling(sB)
	client := urpc.NewClient(cA)

	return createText(path, func(w *bufio.Writer) {
		call := func(method string, arg *UrpcArg) {
			var res UrpcArg
			err := client.Call(method, arg, &res)
			res.Close()
			req, reqFds := up.take()
			rep, repFds := down.take()
			fmt.Fprintf(w, "call %s %s %d %s %d %s\n", method, urpcHex(req), reqFds, urpcHex(rep), repFds, urpcErr(err))
		}
		for _, a := range urpcArgs() {
			call("UrpcSvc.Echo", &a)
		}
		call("UrpcSvc.Fail", &UrpcArg{Name: "boom <x>"})
		call("UrpcSvc.Nope", &UrpcArg{})
		call("urpcsvc.echo", &UrpcArg{})
		call("UrpcSvc.Stop", &UrpcArg{})
		for _, n := range []int{0, 1, 3, 129} {
			call("UrpcSvc.Files", &UrpcArg{Count: n})
		}
		for _, n := range []int{1, 2} {
			a := &UrpcArg{Name: "with files"}
			for i := 0; i < n; i++ {
				f, err := os.Open(os.DevNull)
				if err != nil {
					panic(err)
				}
				defer f.Close()
				a.Files = append(a.Files, f)
			}
			call("UrpcSvc.Echo", a)
		}
		client.Close()

		// Raw requests to a real server, one connection each.
		raws := []string{
			`{"method":"UrpcSvc.Echo"}`,
			`{"method":"UrpcSvc.Echo","arg":null}`,
			`{"METHOD":"UrpcSvc.Echo","ARG":{"name":"x","COUNT":3,"TAGGED_NAME":"t"}}`,
			" \n\t{\"method\":\"UrpcSvc.Echo\",\"arg\":{}}",
			`{"method":"UrpcSvc.Echo","arg":{"Unknown":1,"Name":"u","Inner":{"A":1,"B":"x","C":2}}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Name":"a","Name":"b"}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Name":"\u00e9\ud834\udd1e<\/"}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Data":"AAEC//4="}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Big":18446744073709551615,"Neg":-9223372036854775808,"Ratio":1e400}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Big":18446744073709551615,"Neg":-9223372036854775808,"Ratio":2.5E-3}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Count":"str"}}`,
			`{"method":"UrpcSvc.Echo","arg":{"Count":1.5}}`,
			`{"method":"UrpcSvc.Echo","arg":[1]}`,
			`{"method":"UrpcSvc.Fail","arg":{"Name":"\u2028"}}`,
			`{"arg":{}}`,
			`{"method":5}`,
			`garbage`,
			`[]`,
			`null`,
		}
		for _, raw := range raws {
			a, b, err := unet.SocketPair(false)
			if err != nil {
				panic(err)
			}
			s := urpc.NewServer()
			s.Register(UrpcSvc{})
			done := make(chan struct{})
			go func() {
				s.Handle(b)
				close(done)
			}()
			if _, err := a.Write([]byte(raw)); err != nil {
				panic(err)
			}
			got, hangup := urpcRawReply(a, done)
			fmt.Fprintf(w, "raw %s %s %s\n", urpcHex([]byte(raw)), urpcHex(got), urpcHex([]byte(hangup)))
			a.Close()
			<-done
		}

		// Raw replies to a real client.
		replies := []string{
			`{"success":true,"err":"","result":{"Name":"r","Count":7,"Inner":{"A":1,"B":"b"}}}`,
			`{"success":false,"err":"boom","result":null}`,
			`{"success":false}`,
			`{"SUCCESS":true,"ERR":"x","Result":{"Name":"n","Count":7}}`,
			`{"success":true,"result":null}`,
			`{"success":true}`,
			`{"success":true,"err":null,"result":{"Name":"\u00e9","Big":18446744073709551615}}`,
			`  {"success":true,"result":{}}`,
			``,
			`{"success":true,"result":`,
			`   `,
			`{"success":"yes"}`,
			`{"success":true,"err":5}`,
			`[1,2]`,
			`null`,
			`"str"`,
		}
		for _, rep := range replies {
			a, b, err := unet.SocketPair(false)
			if err != nil {
				panic(err)
			}
			go func() {
				buf := make([]byte, 1<<16)
				var got []byte
				for !json.Valid(got) {
					n, err := b.Read(buf)
					if err != nil {
						return
					}
					got = append(got, buf[:n]...)
				}
				if rep != "" {
					b.Write([]byte(rep))
				}
				b.Close()
			}()
			c := urpc.NewClient(a)
			res := UrpcArg{Name: "init", Count: 1}
			err = c.Call("UrpcSvc.Echo", &UrpcArg{}, &res)
			out, _ := json.Marshal(&res)
			fmt.Fprintf(w, "client %s %s %s\n", urpcHex([]byte(rep)), urpcErr(err), urpcHex(out))
			c.Close()
		}
	})
}
