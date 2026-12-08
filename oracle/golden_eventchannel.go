package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"z.gfire.dev/gvx/pkg/eventchannel"
)

func init() {
	registerGolden("eventchannel", goldenEventchannel)
}

// eventchannelTypes are the messages the golden stream carries. None of them
// reaches a map field, so Go's default (non-deterministic) Marshal inside the
// emitter is deterministic for them.
var eventchannelTypes = []protoreflect.FullName{
	"gvisor.DebugEvent",
	"gvisor.MetricUpdate",
	"gvisor.MetricRegistration",
	"gvisor.Strace",
	"gvisor.UncaughtSignal",
	"gvisor.UnimplementedSyscall",
	"gvisor.SentryTcpListenEvent",
	"gvisor.MemoryUsageEvent",
}

// eventchannelTime matches the time.Now line ProcessAll prints.
var eventchannelTime = regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d.*m=[+-]\d+\.\d{9}$`)

// goldenEventchannel writes the socket emitter's byte stream and what
// ProcessAll prints for it.
//
// stream.txt:
//
//	in <plain|debug> <full name> <hex>    a message, emitted directly or through DebugEmitterFrom
//	stream <hex>                          everything the socket received
//	out <filters,...|-> <hex>             ProcessAll output on the debug-only stream, times replaced by <time>
//	err <filters|-> <error or ->          ProcessAll result
func goldenEventchannel(dir string) error {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	sock, err := eventchannel.SocketEmitter(fds[0])
	if err != nil {
		return err
	}
	debug := eventchannel.DebugEmitterFrom(sock)
	peer := os.NewFile(uintptr(fds[1]), "peer")
	var got bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(&got, peer)
		done <- err
	}()

	// A second socket receives only the debug events, for ProcessAll.
	dfds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	dsock, err := eventchannel.SocketEmitter(dfds[0])
	if err != nil {
		return err
	}
	donly := eventchannel.DebugEmitterFrom(dsock)
	dpeer := os.NewFile(uintptr(dfds[1]), "dpeer")
	var dgot bytes.Buffer
	ddone := make(chan error, 1)
	go func() {
		_, err := io.Copy(&dgot, dpeer)
		ddone <- err
	}()

	var lines []string
	for ti, name := range eventchannelTypes {
		mt, err := protoregistry.GlobalTypes.FindMessageByName(name)
		if err != nil {
			return err
		}
		for k := 0; k < 4; k++ {
			r := rand.New(rand.NewPCG(uint64(100+ti), uint64(k)))
			m := mt.New()
			if k > 0 {
				protoGFill(m, r, 0, k)
			}
			b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.Interface())
			if err != nil {
				return err
			}
			kind := "plain"
			e := eventchannel.Emitter(sock)
			if k%2 == 1 {
				kind, e = "debug", debug
			}
			lines = append(lines, fmt.Sprintf("in %s %s %s", kind, name, hex.EncodeToString(b)))
			if hangup, err := e.Emit(m.Interface()); err != nil || hangup {
				return fmt.Errorf("emit %s: %v %v", name, hangup, err)
			}
			if _, err := donly.Emit(m.Interface()); err != nil {
				return err
			}
		}
	}
	if err := sock.Close(); err != nil {
		return err
	}
	if err := dsock.Close(); err != nil {
		return err
	}
	if err := <-done; err != nil {
		return err
	}
	if err := <-ddone; err != nil {
		return err
	}
	lines = append(lines, "stream "+hex.EncodeToString(got.Bytes()), "dstream "+hex.EncodeToString(dgot.Bytes()))

	for _, filters := range [][]string{nil, {"gvisor.Strace", "gvisor.MetricUpdate"}, {"gvisor.DebugEvent"}} {
		out, err := os.CreateTemp("", "eventchannel")
		if err != nil {
			return err
		}
		perr := eventchannel.ProcessAll(bytes.NewReader(dgot.Bytes()), filters, out)
		text, err := os.ReadFile(out.Name())
		out.Close()
		os.Remove(out.Name())
		if err != nil {
			return err
		}
		text = eventchannelTime.ReplaceAll(text, []byte("<time>"))
		key := "-"
		if len(filters) > 0 {
			key = fmt.Sprint(filters[0])
			for _, f := range filters[1:] {
				key += "," + f
			}
		}
		errText := "-"
		if perr != nil {
			errText = perr.Error()
		}
		lines = append(lines, fmt.Sprintf("out %s %s", key, hex.EncodeToString(text)), fmt.Sprintf("err %s %s", key, errText))
	}
	return createText(filepath.Join(dir, "stream.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	})
}
