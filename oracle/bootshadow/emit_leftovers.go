//go:build ignore

// Copied with emit.go into the runsc/boot shadow package (see emit.go).
//
// NAT blob cases: CreateLinksAndRoutes with NATBlob set, over the blobs that
// runsc/sandbox writes (tests/golden/natblob, from the natblob step), with
// the resulting nat table read back through the netfilter package's own
// converter. Compat cases: the compatibility log emitter of compat.go and
// compat_amd64.go fed UnimplementedSyscall events.

package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"time"
	_ "unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/log"
	rpb "z.gfire.dev/gvx/pkg/sentry/arch/registers_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	spb "z.gfire.dev/gvx/pkg/sentry/unimpl/unimplemented_syscall_go_proto"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
)

//go:linkname natConvertNetstackToBinary4 z.gfire.dev/gvx/pkg/sentry/socket/netfilter.convertNetstackToBinary4
func natConvertNetstackToBinary4(stk *stack.Stack, tablename linux.TableName) (linux.KernelIPTGetEntries, linux.IPTGetinfo, error)

// natBlobs reads the blobs of the natblob golden step, by scenario name.
func natBlobs() map[string][]byte {
	f, err := os.Open("../../tests/golden/natblob/scenarios.txt")
	if err != nil {
		panic(err)
	}
	defer f.Close()
	blobs := map[string][]byte{}
	name := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if s, ok := strings.CutPrefix(l, "scenario "); ok {
			name = s
		} else if s, ok := strings.CutPrefix(l, "blob "); ok && s != "nil" {
			_, h, _ := strings.Cut(s, " ")
			b, err := hex.DecodeString(h)
			if err != nil {
				panic(err)
			}
			blobs[name] = b
		}
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}
	return blobs
}

func emitNATCases() {
	blobs := natBlobs()
	lo := `"LoopbackLinks":[{"Name":"lo","Addresses":[{"Address":"127.0.0.1","PrefixLen":8}],"Routes":[{"Destination":{"IP":"127.0.0.0","Mask":"/wAAAA=="}}]}]`
	cases := []struct {
		args  string
		blob  []byte
		files int
	}{
		{`{` + lo + `,"NATBlob":true}`, blobs["rules-legacy"], 1},
		{`{"NATBlob":true}`, blobs["empty-legacy"], 1},
		{`{"NATBlob":true}`, blobs["rules-nftables"], 1},
		{`{"NATBlob":true}`, blobs["legacy-wins"], 1},
		{`{"NATBlob":true}`, blobs["rules-legacy"][:100], 1},
		{`{"NATBlob":true}`, blobs["rules-legacy"][:1000], 1},
		// A blob shorter than linux.IPTReplace panics in Go.
		{`{"NATBlob":true}`, nil, 0},
	}
	var natName linux.TableName
	copy(natName[:], "nat")
	for i, c := range cases {
		p("case nat %d", i)
		p("netargs %s", c.args)
		p("natblob %d %x", c.files, c.blob)
		var args sentryapi.CreateLinksAndRoutesArgs
		if err := json.Unmarshal([]byte(c.args), &args); err != nil {
			panic(err)
		}
		creator := newSandboxNetstackCreator(newConf(nil), nil, &uniq{})
		s, err := creator.newEmptySandboxNetworkStack()
		if err != nil {
			panic(err)
		}
		for j := 0; j < c.files; j++ {
			f, err := os.CreateTemp("", "bootshadow_nat_")
			if err != nil {
				panic(err)
			}
			os.Remove(f.Name())
			if _, err := f.Write(c.blob); err != nil {
				panic(err)
			}
			if _, err := f.Seek(0, 0); err != nil {
				panic(err)
			}
			defer f.Close()
			args.FilePayload.Files = append(args.FilePayload.Files, f)
		}
		n := &Network{Stack: s.Stack, Kernel: &kernel.Kernel{}}
		err = n.CreateLinksAndRoutes(&args, nil)
		p("result %q", errStr(err))
		dumpStack(s.Stack)
		entries, info, err := natConvertNetstackToBinary4(s.Stack, natName)
		if err != nil {
			p("natread %q", err.Error())
			continue
		}
		ib := make([]byte, info.SizeBytes())
		info.MarshalBytes(ib)
		eb := make([]byte, entries.SizeBytes())
		entries.MarshalBytes(eb)
		p("natinfo %x", ib)
		p("natentries %x", eb)
	}
}

// compatCapture records the messages of a compat emitter's sink.
type compatCapture struct{ lines *[]string }

func (c compatCapture) Emit(_ int, level log.Level, _ time.Time, format string, v ...any) {
	*c.lines = append(*c.lines, fmt.Sprintf("%d %s", level, fmt.Sprintf(format, v...)))
}

var (
	compatTime   = regexp.MustCompile(`"time":"[^"]*"`)
	compatCaller = regexp.MustCompile(`"log":"[A-Za-z0-9_.]+:[0-9]+\] `)
)

// compatEvent sends one UnimplementedSyscall event and prints it with the
// messages it logged.
func compatEvent(ce *compatEmitter, lines *[]string, sysno uint64, a [6]uint64) {
	regs := newRegs()
	regs.GetArch().(*rpb.Registers_Amd64).Amd64.OrigRax = sysno
	for j, v := range a {
		setArgVal(j, v, regs)
	}
	*lines = (*lines)[:0]
	hang, err := ce.Emit(&spb.UnimplementedSyscall{Tid: 7, Registers: regs})
	p("compat %d %d,%d,%d,%d,%d,%d %t %q %q", sysno, a[0], a[1], a[2], a[3], a[4], a[5], hang, errStr(err), *lines)
}

func emitCompatCases() {
	p("case compat")
	ce, err := newCompatEmitter(0)
	if err != nil {
		panic(err)
	}
	var lines []string
	ce.sink = &log.BasicLogger{Level: log.Info, Emitter: compatCapture{&lines}}
	// Other messages are ignored.
	hang, err := ce.Emit(&rpb.Registers{})
	p("compatother %t %q", hang, errStr(err))
	r := rand.New(rand.NewSource(0x636f6d706174))
	sysnos := []uint64{unix.SYS_PRCTL, unix.SYS_IOCTL, unix.SYS_EPOLL_CTL, unix.SYS_SHMCTL, unix.SYS_FUTEX,
		unix.SYS_FALLOCATE, unix.SYS_GETSOCKOPT, unix.SYS_SETSOCKOPT, unix.SYS_SEMCTL, unix.SYS_ARCH_PRCTL,
		0, 1, 333, 450, 999, 5000}
	vals := []uint64{0, 1, 2, 0xff, 0x7fffffff, 0xffffffffffffffff}
	for i := 0; i < 400; i++ {
		sysno := sysnos[r.Intn(len(sysnos))]
		var a [6]uint64
		for j := range a {
			if r.Intn(4) == 0 {
				a[j] = r.Uint64()
			} else {
				a[j] = vals[r.Intn(len(vals))]
			}
		}
		compatEvent(ce, &lines, sysno, a)
	}
	// An args tracker reports at most reportLimit distinct keys.
	for i := uint64(0); i < 110; i++ {
		compatEvent(ce, &lines, unix.SYS_IOCTL, [6]uint64{3, 0x5400 + i})
		compatEvent(ce, &lines, unix.SYS_SETSOCKOPT, [6]uint64{3, i % 3, i})
	}
	if err := ce.Close(); err != nil {
		panic(err)
	}

	// With a user log file, messages also go to it in Kubernetes JSON.
	p("case compatlog")
	f, err := os.CreateTemp("", "bootshadow_compat_")
	if err != nil {
		panic(err)
	}
	os.Remove(f.Name())
	defer f.Close()
	fd, err := unix.Dup(int(f.Fd()))
	if err != nil {
		panic(err)
	}
	// newCompatEmitter owns fd from here on.
	ce2, err := newCompatEmitter(fd)
	if err != nil {
		panic(err)
	}
	ce2.Emit(&spb.UnimplementedSyscall{Tid: 1, Registers: func() *rpb.Registers {
		regs := newRegs()
		regs.GetArch().(*rpb.Registers_Amd64).Amd64.OrigRax = unix.SYS_IOCTL
		setArgVal(1, 0x5401, regs)
		return regs
	}()})
	ce2.Emit(&spb.UnimplementedSyscall{Tid: 1, Registers: func() *rpb.Registers {
		regs := newRegs()
		regs.GetArch().(*rpb.Registers_Amd64).Amd64.OrigRax = 999
		setArgVal(0, 0x10, regs)
		return regs
	}()})
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fd/%d", int(f.Fd())))
	if err != nil {
		panic(err)
	}
	// The source position names the Go file; the port names its own.
	s := compatTime.ReplaceAllString(string(b), `"time":"$$TIME"`)
	p("compatlog %q", compatCaller.ReplaceAllString(s, `"log":"$$FILE:$$LINE] `))
}
