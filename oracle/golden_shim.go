package main

// Golden data for pkg/shim/v1/runtimeoptions and pkg/shim/v1/taskserver.
//
// runtimeoptions.txt replays the gogo-generated Options codec. taskserver.txt
// records the bytes a real taskserver endpoint (containerd ttrpc underneath)
// sends back for requests from the real ttrpc client and for raw frames.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/containerd/ttrpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"z.gfire.dev/gvx/pkg/shim/v1/runtimeoptions"
	"z.gfire.dev/gvx/pkg/shim/v1/taskserver"
	pb "z.gfire.dev/gvx/pkg/shim/v1/taskserver/task_server_go_proto"
)

func init() {
	registerGolden("shim", goldenShim)
}

// shimHex renders b as hex, or "-" when empty so fields stay space separated.
func shimHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func goldenShim(dir string) error {
	if err := shimRuntimeOptions(filepath.Join(dir, "runtimeoptions.txt")); err != nil {
		return err
	}
	return shimTaskServer(filepath.Join(dir, "taskserver.txt"))
}

// shimRuntimeOptions writes:
//
//	m <type_url> <config_path> <size> <marshal> <String()>
//	u <input> <error or -> <type_url> <config_path>
//
// Every field is hex ("-" when empty).
func shimRuntimeOptions(path string) error {
	values := [][2]string{
		{"", ""},
		{"io.containerd.runsc.v1.options", ""},
		{"", "/etc/containerd/runsc.toml"},
		{"io.containerd.runsc.v1.options", "/etc/containerd/runsc.toml"},
		{"\x00\xff\xfe", "caf\xc3\xa9 \xe2\x80\xa8"},
		{string(make([]byte, 127)), string(make([]byte, 128))},
		{string(patternBytes(300, 41)), string(patternBytes(2000, 42))},
	}
	var inputs [][]byte
	return createText(path, func(w *bufio.Writer) {
		for _, v := range values {
			o := &runtimeoptions.Options{TypeUrl: v[0], ConfigPath: v[1]}
			b, err := o.Marshal()
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "m %s %s %d %s %s\n", shimHex([]byte(v[0])), shimHex([]byte(v[1])), o.Size(), shimHex(b), shimHex([]byte(o.String())))
			inputs = append(inputs, b)
		}
		var nilOpts *runtimeoptions.Options
		fmt.Fprintf(w, "n %d %s\n", nilOpts.Size(), shimHex([]byte(nilOpts.String())))

		hand := []string{
			"0a", "0a05616263", "0a03616263", "12", "1201", "1200", "0a00",
			"0b", "0c", "0d", "0e", "0f", "08", "0801", "09", "0900000000000000", "090000000000000000",
			"15", "1500000000", "1d00000000", "0a80", "0aff", "0affffffffffffffffff01", "0affffffffffffffffff7f",
			"0affffffffffffffffffff01", "0a8080808080808080807f", "00", "0000", "0700", "80", "8000", "800100",
			"1801", "18ff01", "1a00", "1a0161", "1a02", "1b", "1b1c", "1b0a00", "1b1c0a00", "1c", "1b0b1c1c", "1b0b1c",
			"20ffffffffffffffffff01", "22ffffffffffffffffff7f", "22ffffffffffffffff7f", "2280808080808080808001",
			"2280808080808080808000", "f8ffffff0f00", "faffffff0f00", "ffffffff0f", "0f0a", "11", "f80100",
			"0a016112016220012a0263640a0165", "120161120162", "0a0161fa01020102", "fa0102",
			"0a0162ff", "1a8080808008", "1a80808080808080807f", "1affffffffffffffff7f",
		}
		for _, h := range hand {
			b, err := hex.DecodeString(h)
			if err != nil {
				panic(err)
			}
			inputs = append(inputs, b)
		}
		r := rand.New(rand.NewPCG(51, 52))
		for i := 0; i < 600; i++ {
			n := r.IntN(24)
			b := make([]byte, n)
			for j := range b {
				// Bias toward small tags and lengths so parsing gets past the first byte.
				switch r.IntN(4) {
				case 0:
					b[j] = byte(r.IntN(0x20))
				case 1:
					b[j] = []byte{0x0a, 0x12, 0x08, 0x10, 0x18, 0x1a}[r.IntN(6)]
				default:
					b[j] = byte(r.Uint32())
				}
			}
			inputs = append(inputs, b)
		}
		for i := 0; i < len(values); i++ {
			b := inputs[i]
			for cut := 0; cut < len(b) && cut < 40; cut++ {
				inputs = append(inputs, b[:cut])
			}
		}
		for _, in := range inputs {
			var o runtimeoptions.Options
			err := o.Unmarshal(in)
			es := "-"
			if err != nil {
				es = shimHex([]byte(err.Error()))
			}
			fmt.Fprintf(w, "u %s %s %s %s\n", shimHex(in), es, shimHex([]byte(o.TypeUrl)), shimHex([]byte(o.ConfigPath)))
		}
	})
}

// shimTaskService is a deterministic GvisorTaskServiceExt. The C# tests
// implement the same rules.
type shimTaskService struct{}

func (shimTaskService) Checkpoint(ctx context.Context, req *pb.CheckpointRequest) (*pb.CheckpointResponse, error) {
	switch req.Id {
	case "":
		return nil, errors.New("checkpoint: empty id")
	case "missing":
		return nil, &os.PathError{Op: "open", Path: req.ImagePath, Err: syscall.ENOENT}
	case "denied":
		return nil, &os.PathError{Op: "open", Path: req.ImagePath, Err: syscall.EACCES}
	case "exists":
		return nil, &os.PathError{Op: "mkdir", Path: req.ImagePath, Err: syscall.EEXIST}
	case "eof":
		return nil, io.EOF
	case "short":
		return nil, io.ErrUnexpectedEOF
	case "canceled":
		return nil, context.Canceled
	case "deadline":
		return nil, context.DeadlineExceeded
	}
	return &pb.CheckpointResponse{}, nil
}

func (shimTaskService) Wait(ctx context.Context, req *pb.WaitRequest) (*pb.WaitResponse, error) {
	if req.Id == "nil" {
		return nil, nil
	}
	return &pb.WaitResponse{ExitStatus: req.Pid*2 + int32(req.WaitType) + req.RootPid}, nil
}

func (shimTaskService) State(ctx context.Context, req *pb.StateRequest) (*pb.StateResponse, error) {
	if req.Id == "gone" {
		return nil, status.Errorf(codes.NotFound, "container %s not found", req.Id)
	}
	st := "running"
	if req.Debug != nil {
		st += ":" + req.Debug.DebugLog
	}
	return &pb.StateResponse{Id: req.Id, State: st, Pid: 42}, nil
}

func (shimTaskService) Version(ctx context.Context, req *pb.VersionRequest) (*pb.VersionResponse, error) {
	return &pb.VersionResponse{Version: "gvx-oracle 1.0"}, nil
}

// shimRecConn records the bytes read from and written to a connection.
type shimRecConn struct {
	net.Conn
	mu   sync.Mutex
	in   []byte
	out  []byte
	read chan struct{}
}

func (c *shimRecConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.in = append(c.in, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *shimRecConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.out = append(c.out, p...)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *shimRecConn) take() (out, in []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, in = c.out, c.in
	c.out, c.in = nil, nil
	return
}

// shimReadFrame reads one ttrpc frame (10-byte header and payload).
func shimReadFrame(c net.Conn) ([]byte, error) {
	h := make([]byte, 10)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	p := make([]byte, binary.BigEndian.Uint32(h))
	if _, err := io.ReadFull(c, p); err != nil {
		return nil, err
	}
	return append(h, p...), nil
}

// shimFrame builds a ttrpc frame.
func shimFrame(stream uint32, typ, flags byte, p []byte) []byte {
	h := make([]byte, 10, 10+len(p))
	binary.BigEndian.PutUint32(h, uint32(len(p)))
	binary.BigEndian.PutUint32(h[4:], stream)
	h[8], h[9] = typ, flags
	return append(h, p...)
}

// shimTaskServer writes one line per exchange:
//
//	call <method> <request frame> <response frame> <client error or ->
//	raw <name> <request bytes> <oversize padding length> <response frame>
//	addr <rootDir-relative socket name>
func shimTaskServer(path string) error {
	root, err := os.MkdirTemp("", "gvx-shim")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	ep, err := taskserver.NewServer(root, "sbx")
	if err != nil {
		return err
	}
	ep.RegisterService(shimTaskService{})
	ctx := context.Background()
	go ep.Serve(ctx)
	defer ep.Shutdown(ctx)
	rel, err := filepath.Rel(root, ep.Address())
	if err != nil {
		return err
	}

	return createText(path, func(w *bufio.Writer) {
		fmt.Fprintf(w, "addr %s\n", rel)
		conn, err := net.Dial("unix", ep.Address())
		if err != nil {
			panic(err)
		}
		rc := &shimRecConn{Conn: conn}
		client := ttrpc.NewClient(rc)
		call := func(method string, req, resp proto.Message) {
			err := client.Call(ctx, "gvisor.task.TaskService", method, req, resp)
			out, in := rc.take()
			es := "-"
			if err != nil {
				es = shimHex([]byte(err.Error()))
			}
			fmt.Fprintf(w, "call %s %s %s %s\n", method, shimHex(out), shimHex(in), es)
		}
		call("Version", &pb.VersionRequest{}, &pb.VersionResponse{})
		for _, id := range []string{"c1", "gone", "", "caf\u00e9"} {
			call("State", &pb.StateRequest{Id: id}, &pb.StateResponse{})
		}
		call("State", &pb.StateRequest{Id: "c2", Debug: &pb.Debug{DebugLog: "/tmp/log", DebugLogFd: 7}}, &pb.StateResponse{})
		call("Wait", &pb.WaitRequest{Id: "c1", Pid: 5, WaitType: pb.WaitRequest_WaitType(1), RootPid: 3}, &pb.WaitResponse{})
		call("Wait", &pb.WaitRequest{Id: "c1", Pid: -9}, &pb.WaitResponse{})
		call("Wait", &pb.WaitRequest{Id: "nil"}, &pb.WaitResponse{})
		for _, id := range []string{"c1", "", "missing", "denied", "exists", "eof", "short", "canceled", "deadline"} {
			call("Checkpoint", &pb.CheckpointRequest{
				Id: id, ImagePath: "/img/" + id, Direct: true, Compression: "flate-best-speed",
				Debug: &pb.Debug{DebugLog: "d"}, WorkPath: "/work", FsPath: "/fs",
			}, &pb.CheckpointResponse{})
		}
		client.Close()

		// Raw frames on a fresh connection, one response each.
		conn, err = net.Dial("unix", ep.Address())
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		mreq := func(service, method string, payload []byte) []byte {
			b, err := proto.Marshal(&ttrpc.Request{Service: service, Method: method, Payload: payload})
			if err != nil {
				panic(err)
			}
			return b
		}
		vreq, _ := proto.Marshal(&pb.StateRequest{Id: "raw"})
		type rawCase struct {
			name string
			req  []byte
			pad  int
		}
		cases := []rawCase{
			{"unknown-service", shimFrame(1, 1, 0, mreq("gvisor.task.Nope", "Version", nil)), 0},
			{"unknown-method", shimFrame(3, 1, 0, mreq("gvisor.task.TaskService", "Nope", nil)), 0},
			{"even-stream", shimFrame(4, 1, 0, mreq("gvisor.task.TaskService", "Version", nil)), 0},
			{"reused-stream", shimFrame(3, 1, 0, mreq("gvisor.task.TaskService", "Version", nil)), 0},
			{"state", shimFrame(5, 1, 0, mreq("gvisor.task.TaskService", "State", vreq)), 0},
			{"empty-request", shimFrame(7, 1, 0, nil), 0},
			{"metadata", shimFrame(9, 1, 0, func() []byte {
				b, _ := proto.Marshal(&ttrpc.Request{Service: "gvisor.task.TaskService", Method: "Version",
					TimeoutNano: 5000000000, Metadata: []*ttrpc.KeyValue{{Key: "k", Value: "v"}}})
				return b
			}()), 0},
			{"unknown-fields", shimFrame(11, 1, 0, append(mreq("gvisor.task.TaskService", "Version", nil), 0x30, 0x01, 0x3a, 0x01, 0x78)), 0},
			{"oversize", shimFrame(13, 1, 0, nil)[:10], 4<<20 + 1},
			{"after-oversize", shimFrame(15, 1, 0, mreq("gvisor.task.TaskService", "Version", nil)), 0},
			// The two cases below carry protobuf-go error text; C# checks the code only.
			{"bad-request", shimFrame(17, 1, 0, []byte{0xff}), 0},
			{"bad-payload", shimFrame(19, 1, 0, mreq("gvisor.task.TaskService", "State", []byte{0x0a, 0x05})), 0},
		}
		for _, c := range cases {
			req := c.req
			if c.pad > 0 {
				binary.BigEndian.PutUint32(req, uint32(c.pad))
			}
			if _, err := conn.Write(req); err != nil {
				panic(err)
			}
			if c.pad > 0 {
				if _, err := conn.Write(make([]byte, c.pad)); err != nil {
					panic(err)
				}
			}
			resp, err := shimReadFrame(conn)
			if err != nil {
				panic(fmt.Sprintf("%s: %v", c.name, err))
			}
			fmt.Fprintf(w, "raw %s %s %d %s\n", c.name, shimHex(req), c.pad, shimHex(resp))
		}
	})
}
