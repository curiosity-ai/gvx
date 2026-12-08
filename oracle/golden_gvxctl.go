package main

// Golden data for pkg/gvx/control (tests/golden/gvxctl). The pure parts
// (policy filtering, endpoint parsing, frames, JSON) run through the
// exported API. runtimeSocketDirFor and supportsControlFDs are unexported,
// so a shadow build runs them with oracle/gvxctlshadow/emit.go. Endpoint,
// errno, and conversation scenarios come from oracle/gvxctldrive, which
// oracle/hostgolden also runs on the Windows and macOS runners.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/klauspost/compress/zstd"
	"gvx.oracle/gvxctldrive"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

func init() { registerGolden("gvxctl", goldenGvxctl) }

func goldenGvxctl(dir string) error {
	if err := createText(filepath.Join(dir, "pure.txt"), gvxctlPure); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "frames.txt"), gvxctlFrames); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "json.txt"), gvxctlJSON); err != nil {
		return err
	}
	if err := runOSShadow(osShadow{
		src: "pkg/gvx/control",
		pkg: "control",
		files: []string{"protocol.go", "types.go", "endpoint.go", "endpoint_unix.go", "errno_unix.go", "mux.go", "server.go",
			"client.go", "scm_other.go", "peercred_other.go", "fd_other.go"},
		emitDir: "gvxctlshadow",
	}, filepath.Join(dir, "sockdir.txt")); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "errno.txt"), func(w *bufio.Writer) { gvxctldrive.Errno(w) }); err != nil {
		return err
	}
	// Conversations run twice; any difference means the transcript is not
	// deterministic.
	var runs [2]string
	for i := range runs {
		tmp, err := os.MkdirTemp("", "gvxctl_conv_")
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		err = gvxctldrive.Conversations(&buf, tmp)
		if err == nil {
			err = gvxctldrive.FDScenario(&buf, tmp)
		}
		os.RemoveAll(tmp)
		if err != nil {
			return err
		}
		runs[i] = buf.String()
	}
	if runs[0] != runs[1] {
		return errors.New("gvxctl conversations differ between runs")
	}
	if err := os.WriteFile(filepath.Join(dir, "conv.txt"), []byte(runs[0]), 0o644); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "gvxctl_ep_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var buf bytes.Buffer
	if err := gvxctldrive.Endpoint(&buf, tmp); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "endpoint.txt"), buf.Bytes(), 0o644)
}

func gvxctlErr(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + err.Error()
}

func gvxctlPure(w *bufio.Writer) {
	for _, in := range []string{"", "default", " ReadOnly ", "checkpoint-only", "bogus", "CHECKPOINT-ONLY\t", "read only"} {
		p, err := control.ParsePolicy(in)
		fmt.Fprintf(w, "policy %q %q %s\n", in, p, gvxctlErr(err))
	}
	for _, in := range [][]string{nil, {"exec"}, {"EXEC.tty"}, {"port"}, {""}, {" "}, {"bogus"}, {"exec", "nope.x"}, {"net"}, {"net.dial"}, {"mount."}, {"resource.memory.x"}, {"system"}, {"\u212aernel.log"}} {
		fmt.Fprintf(w, "disable %q %s\n", in, gvxctlErr(control.ValidateDisableList(in)))
	}
	all := gvxctldrive.ServerCaps()
	all = append(all, "debug", "zzz", "exec", "system.ping")
	for _, policy := range []control.Policy{"", control.PolicyDefault, control.PolicyReadOnly, control.PolicyCheckpointOnly, "weird"} {
		for _, dis := range [][]string{nil, {"exec"}, {"port", "MOUNT"}, {"net.policy"}, {"system.ping", "debug"}, {" kernel "}} {
			fmt.Fprintf(w, "filter %q %q %q\n", policy, dis, control.FilterCapabilities(all, policy, dis))
		}
	}
	methods := []string{control.MethodPing, control.MethodInspect, control.MethodStats, control.MethodEvents, control.MethodPause,
		control.MethodUnpause, control.MethodStop, control.MethodCheckpoint, control.MethodCheckpointStream, control.MethodExecStart,
		control.MethodFSStat, control.MethodFSExport, control.MethodFSImport, control.MethodResourceUpdate, control.MethodPortList,
		control.MethodPortAdd, control.MethodPortRemove, control.MethodNetDial, control.MethodNATPolicyGet, control.MethodNATPolicySet,
		control.MethodUnixForward, control.MethodUnixAccept, control.MethodMountList, control.MethodMountAdd, control.MethodMountRemount,
		control.MethodMountRemove, control.MethodMountServe, control.MethodProcList, control.MethodProcSignal, control.MethodKernelLog,
		control.MethodDebugLogLevel, "bogus"}
	capSets := [][]string{gvxctldrive.ServerCaps(), control.FilterCapabilities(all, control.PolicyReadOnly, nil),
		{"resource.cpu"}, {"port.any_bind"}, {"mount.bind"}, {"mount.volume_attach", "resource.tuning"}, nil}
	for i, caps := range capSets {
		var allowed []string
		for _, m := range methods {
			if control.MethodAllowed(m, caps) {
				allowed = append(allowed, m)
			}
		}
		fmt.Fprintf(w, "allowed %d %q\n", i, allowed)
	}
	for _, pe := range []*control.ProtoError{{Code: control.CodeBusy}, {Code: control.CodeInternal, Message: "x: y"}, {Code: "", Message: "m"}} {
		fmt.Fprintf(w, "proto %q\n", pe.Error())
	}
	wrapped := fmt.Errorf("outer: %w", control.NewErrorf(control.CodeNotFound, "id %d", 7))
	fmt.Fprintf(w, "iscode %v %v %v %q\n", control.IsCode(wrapped, control.CodeNotFound), control.IsCode(wrapped, control.CodeBusy), control.IsCode(errors.New("x"), control.CodeBusy), wrapped.Error())
	for _, in := range []string{"", "  ", "tcp://127.0.0.1:7", "tcp://localhost:9", "tcp://[::1]:1", "tcp://10.0.0.1:5", "tcp://127.0.0.1", "tcp://host:1",
		"unix:///run/x.sock", "unix:rel.sock", "127.0.0.1:80", "localhost:8", "[::1]:3", "10.1.1.1:4", "[::ffff:127.0.0.1]:5", "example.com:4",
		"/abs/path.sock", "rel.sock", "C:\\gvx\\x.sock", "host:", ":7", "127.0.0.1:", " 127.0.0.2:9 ", "[fe80::1%eth0]:1", "::1:5", "1.2.3:5", "0.0.0.0:1",
		"tcp://[::ffff:10.0.0.1]:2", "tcp://127.000.0.1:1"} {
		network, address, err := control.ParseEndpoint(in)
		fmt.Fprintf(w, "endpoint %q %q %q %s\n", in, network, address, gvxctlErr(err))
	}
	for _, tc := range [][2]string{{"", ""}, {"", "x"}, {"a", "a"}, {"a", "b"}, {"abc", "ab"}, {"tok", "tok "}} {
		fmt.Fprintf(w, "token %q %q %v\n", tc[0], tc[1], control.TokenMatches(tc[0], tc[1]))
	}
}

// gvxctlFrames writes WriteFrame and ReadFrame vectors.
//
//	w <type> <flags> <ch> <id> <payload hex> <max> -> <hex> | zstd <flags> | err <text>
//	r <hex> <max> -> <type> <flags> <ch> <id> <payload hex> | err <text>
func gvxctlFrames(w *bufio.Writer) {
	type wc struct {
		t     control.FrameType
		flags control.FrameFlags
		ch    control.Channel
		id    uint32
		data  []byte
		max   int
	}
	big := gvxctldrive.Compressible(5000)
	cases := []wc{
		{control.FrameHello, 0, 0, 0, []byte(`{"version":2}`), 0},
		{control.FrameData, control.FlagEndStream, control.ChannelStderr, 0xfffffffe, nil, 0},
		{control.FrameData, 0, 0x1234, 1, []byte{1, 2, 3}, 0},
		{control.FramePing, control.FrameFlags(0xff &^ byte(control.FlagCompressedZstd)), 0, 5, []byte{9, 9}, 0},
		{control.FrameData, 0, 0, 1, make([]byte, 11), 10},
		{control.FrameData, 0, 0, 1, make([]byte, 10), 10},
		{control.FrameData, 0, 0, 1, make([]byte, 300<<10), -1},
		{control.FrameData, 0, 0, 1, make([]byte, 300<<10), 5 << 20},
		{control.FrameResponse, control.FlagCompressedZstd, 0, 1, []byte("x"), 0},
		{control.FrameData, control.FlagCompressedZstd, 0, 1, nil, 0},
		{control.FrameData, control.FlagCompressedZstd | control.FlagEndStream, 2, 3, []byte("ab"), 0},
		{control.FrameData, control.FlagCompressedZstd, 1, 7, big, 0},
		{control.FrameData, control.FlagCompressedZstd, 1, 7, big, 100},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		err := control.WriteFrame(&buf, control.Frame{Type: c.t, Flags: c.flags, Channel: c.ch, StreamID: c.id, Payload: c.data}, c.max)
		desc := fmt.Sprintf("w %02x %02x %d %d %s %d", byte(c.t), byte(c.flags), c.ch, c.id, gvxctlHex(c.data), c.max)
		switch {
		case err != nil:
			fmt.Fprintf(w, "%s -> err %s\n", desc, err)
		case buf.Bytes()[1]&byte(control.FlagCompressedZstd) != 0:
			fmt.Fprintf(w, "%s -> zstd %02x\n", desc, buf.Bytes()[1])
		default:
			fmt.Fprintf(w, "%s -> %s\n", desc, gvxctlHex(buf.Bytes()))
		}
	}
	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	hdr := func(t, flags byte, ch uint16, id uint32, n int) []byte {
		return []byte{t, flags, byte(ch >> 8), byte(ch), byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	z := enc.EncodeAll(big, nil)
	zbig := enc.EncodeAll(make([]byte, 600), nil)
	reads := []struct {
		data []byte
		max  int
	}{
		{nil, 0},
		{hdr(1, 0, 0, 0, 0)[:5], 0},
		{hdr(4, 1, 3, 9, 0), 0},
		{append(hdr(4, 0, 1, 2, 3), 7, 8, 9), 0},
		{append(hdr(4, 0, 1, 2, 3), 7), 0},
		{hdr(4, 0, 1, 2, 11), 10},
		{hdr(4, 0, 1, 2, 0xffffffff), 0},
		{hdr(4, 0, 1, 2, 300<<10), 0},
		{hdr(3, 2, 0, 1, 1), 0},
		{append(hdr(4, 2, 1, 7, len(z)), z...), 0},
		{append(hdr(4, 3, 1, 7, len(zbig)), zbig...), 100},
		{hdr(4, 2, 1, 7, 0), 0},
		{append(hdr(9, 0x80, 0, 0, 2), 1, 2), -5},
	}
	for _, rc := range reads {
		f, err := control.ReadFrame(bytes.NewReader(rc.data), rc.max)
		desc := fmt.Sprintf("r x%s %d", hex.EncodeToString(rc.data), rc.max)
		if err != nil {
			fmt.Fprintf(w, "%s -> err %s\n", desc, err)
			continue
		}
		fmt.Fprintf(w, "%s -> %02x %02x %d %d %s\n", desc, byte(f.Type), byte(f.Flags), f.Channel, f.StreamID, gvxctlHex(f.Payload))
	}
}

func gvxctlHex(b []byte) string {
	if b == nil {
		return "-"
	}
	if len(b) > 64 {
		return fmt.Sprintf("len%d:%s", len(b), hex.EncodeToString(b[:16]))
	}
	return "x" + hex.EncodeToString(b)
}

// gvxctlFill sets every field of v (a pointer) to a value derived from seed.
func gvxctlFill(v reflect.Value, seed *int) {
	*seed++
	s := *seed
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		gvxctlFill(v.Elem(), seed)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Unix(int64(1700000000+s), int64(s*1000+7)).UTC()))
			return
		}
		for i := 0; i < v.NumField(); i++ {
			gvxctlFill(v.Field(i), seed)
		}
	case reflect.String:
		v.SetString(fmt.Sprintf("s%d<&>\u2028\x01é", s))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(-s * 3))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(s * 5))
	case reflect.Slice:
		if v.Type() == reflect.TypeOf(json.RawMessage{}) {
			v.Set(reflect.ValueOf(json.RawMessage(fmt.Sprintf(`{ "k" : [1, "<%d>"] }`, s))))
			return
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte{byte(s), 0xff, 0, 'a'})
			return
		}
		sl := reflect.MakeSlice(v.Type(), 2, 2)
		for i := 0; i < 2; i++ {
			gvxctlFill(sl.Index(i), seed)
		}
		v.Set(sl)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		for i := 0; i < 2; i++ {
			k := reflect.New(v.Type().Key()).Elem()
			k.SetString(fmt.Sprintf("k%d", 2-i))
			e := reflect.New(v.Type().Elem()).Elem()
			gvxctlFill(e, seed)
			m.SetMapIndex(k, e)
		}
		v.Set(m)
	}
}

// gvxctlJSON writes, per message type, the JSON of a zero value and of a
// filled value, then unmarshal cases: type, input, error, and re-marshal.
func gvxctlJSON(w *bufio.Writer) {
	types := []any{
		control.ProtoError{}, control.HelloRequest{}, control.HelloResponse{}, control.RequestEnvelope{}, control.ResponseEnvelope{},
		control.EventEnvelope{}, control.LegacyCheckpointRequest{}, control.LegacyCheckpointResponse{}, control.PingResponse{},
		control.PauseRequest{}, control.StopRequest{}, control.StopResponse{}, control.CheckpointRequest{}, control.CheckpointStreamRequest{},
		control.CheckpointStreamResponse{}, control.ExecStartRequest{}, control.ExecStartResponse{}, control.ExecResizeEvent{},
		control.ExecSignalEvent{}, control.ExecExitEvent{}, control.FSStatRequest{}, control.FSStatResponse{}, control.FSExportRequest{},
		control.FSExportResponse{}, control.FSImportRequest{}, control.FSImportResponse{}, control.ResourceUpdateRequest{},
		control.ResourceSnapshot{}, control.PortRuleInfo{}, control.PortListResponse{}, control.PortAddRequest{}, control.PortAddResponse{},
		control.PortRemoveRequest{}, control.PortRemoveResponse{}, control.NetDialRequest{}, control.NetDialResponse{},
		control.NATPolicyState{}, control.UnixForwardRequest{}, control.UnixForwardResponse{}, control.UnixAcceptEvent{},
		control.UnixRejectEvent{}, control.UnixAcceptRequest{}, control.MountInfo{}, control.MountListResponse{}, control.MountAddRequest{},
		control.MountRemountRequest{}, control.MountRemoveRequest{}, control.MountServeRequest{}, control.MountServeResponse{},
		control.RPCFSRequest{}, control.RPCFSEntry{}, control.RPCFSResponse{}, control.RPCFSNotifyEvent{}, control.ProcessInfo{},
		control.ProcListResponse{}, control.ProcSignalRequest{}, control.StatsRequest{}, control.CPUStatsSample{},
		control.MemoryStatsSample{}, control.NetStatsSample{}, control.BlockStatsSample{}, control.StatsSample{}, control.KernelLogRequest{},
		control.KernelLogRecord{}, control.KernelLogResponse{}, control.EventsRequest{}, control.SandboxEvent{}, control.DebugLogLevelRequest{},
		control.InspectResponse{},
	}
	for _, t := range types {
		name := reflect.TypeOf(t).Name()
		zero, _ := json.Marshal(t)
		fmt.Fprintf(w, "zero %s %s\n", name, zero)
		v := reflect.New(reflect.TypeOf(t))
		seed := 0
		gvxctlFill(v.Elem(), &seed)
		full, err := json.Marshal(v.Interface())
		if err != nil {
			fmt.Fprintf(w, "full %s err %v\n", name, err)
			continue
		}
		fmt.Fprintf(w, "full %s %s\n", name, full)
	}
	decode := []struct {
		t  any
		in string
	}{
		{&control.RequestEnvelope{}, `{"method":"x","params":  {"a" : 1 } }`},
		{&control.RequestEnvelope{}, `{"method":"x","params":null}`},
		{&control.RequestEnvelope{}, `{"METHOD":"x","Params":[1,2]}`},
		{&control.RequestEnvelope{}, `{"method":5}`},
		{&control.RequestEnvelope{}, `{"method":"x"`},
		{&control.RequestEnvelope{}, `[]`},
		{&control.ResponseEnvelope{}, `{"ok":true,"result":"<b>","error":{"code":"BUSY","message":"m","errno":-3,"retryable":true}}`},
		{&control.ResponseEnvelope{}, `{"ok":"yes","error":{"code":7}}`},
		{&control.HelloRequest{}, `{"version":2.5}`},
		{&control.HelloRequest{}, `{"version":99999999999999999999}`},
		{&control.ExecStartRequest{}, `{"argv":["a"],"rows":70000,"cols":-1,"privileged":false}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":"aGVsbG8="}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":"aGVsbG8"}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":"a$=="}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":[1,2,300]}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":null}`},
		{&control.RPCFSRequest{}, `{"id":1,"data":"aGV\nsbG8="}`},
		{&control.StatsSample{}, `{"timestamp":"2023-11-14T22:13:20.000000005Z","pids":3,"extensions":{"x":{"y" : 1}}}`},
		{&control.ResourceUpdateRequest{}, `{"memory_bytes":null,"tuning":{"a":"b"},"net_tx_bps":-1}`},
		{&control.LegacyCheckpointRequest{}, `{"dir":5,"token":"tok"}`},
	}
	for _, d := range decode {
		err := json.Unmarshal([]byte(d.in), d.t)
		out, _ := json.Marshal(d.t)
		fmt.Fprintf(w, "decode %s %q %s %s\n", reflect.TypeOf(d.t).Elem().Name(), d.in, gvxctlErr(err), out)
	}
}
