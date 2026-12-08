package syscallsgolden

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// kernelLogOps drives a kernel.KernelLog with a manual clock. Text arguments
// are hex. Ops:
//
//	new <bufLen>                 a fresh ring
//	now <ns>                     set the clock
//	emit <facility> <level> <hex>
//	flood <n> <len>              emit n records of len 'x' bytes at level 6
//	readall <size> <clear>       print the result of ReadAll
//	read <size>                  print the result of Read
//	unread                       print UnreadSize
//	seqs                         print FirstSeq, NextSeq, and ClearSeq
//	kmsg <seq>                   print Lookup(seq) in /dev/kmsg format
//	levels                       print Levels
//	console <level>              print SetConsoleLevel
//	off, on, clear               ConsoleOff, ConsoleOn, Clear
var kernelLogOps = []string{
	"new 100",
	"buflen",
	"new 5000",
	"buflen",
	"seqs",
	"unread",
	"readall 1000 0",
	"read 1000",
	"now 1500000",
	"emit 0 6 " + hex.EncodeToString([]byte("Booting gVisor")),
	"now 2000123456",
	"emit 0 -1 " + hex.EncodeToString([]byte("two\nlines\n")),
	"now 123456789012345",
	"emit 1 3 " + hex.EncodeToString([]byte("esc\\ape\x01\x7f\xff tab\t")),
	"emit 3 12 " + hex.EncodeToString([]byte("")),
	"emit 0 4 " + hex.EncodeToString([]byte(strings.Repeat("L", 1100))),
	"seqs",
	"unread",
	"kmsg 0",
	"kmsg 1",
	"kmsg 3",
	"kmsg 4",
	"kmsg 5",
	"kmsg 6",
	"readall 4000 0",
	"readall 60 0",
	"readall 10 0",
	"read 10",
	"unread",
	"read 30",
	"read 1",
	"unread",
	"read 4000",
	"unread",
	"read 100",
	"readall 4000 1",
	"seqs",
	"readall 4000 0",
	"emit 0 6 " + hex.EncodeToString([]byte("after clear")),
	"readall 4000 0",
	"clear",
	"readall 4000 0",
	"levels",
	"console 0",
	"console 9",
	"console 3",
	"levels",
	"off",
	"levels",
	"off",
	"on",
	"levels",
	"on",
	"levels",
	// Eviction by record count (4096 >> 5 = 128 records) and by size.
	"new 4096",
	"flood 130 4",
	"seqs",
	"unread",
	"kmsg 0",
	"kmsg 2",
	"read 20",
	"flood 30 100",
	"seqs",
	"unread",
	"read 20",
	"kmsg 140",
	"flood 70 2",
	"seqs",
	"readall 100 0",
}

func writeKernelLog(w *bufio.Writer) error {
	var now time.Duration
	clock := func() time.Duration { return now }
	var l *kernel.KernelLog
	for _, op := range kernelLogOps {
		fmt.Fprintf(w, "> %s\n", op)
		fs := strings.Fields(op)
		n := func(i int) int {
			v, err := strconv.Atoi(fs[i])
			if err != nil {
				panic(op)
			}
			return v
		}
		switch fs[0] {
		case "new":
			l = kernel.NewKernelLog(n(1), clock)
		case "buflen":
			fmt.Fprintf(w, "%d\n", l.BufLen())
		case "now":
			now = time.Duration(n(1))
		case "emit":
			text := ""
			if len(fs) > 3 {
				b, err := hex.DecodeString(fs[3])
				if err != nil {
					return err
				}
				text = string(b)
			}
			l.Emit(n(1), n(2), text)
		case "flood":
			for i := 0; i < n(1); i++ {
				l.Emit(kernel.LogFacilityKern, kernel.LogInfo, strings.Repeat("x", n(2)))
			}
		case "readall":
			fmt.Fprintf(w, "%q\n", l.ReadAll(n(1), n(2) != 0))
		case "read":
			fmt.Fprintf(w, "%q\n", l.Read(n(1)))
		case "unread":
			fmt.Fprintf(w, "%d\n", l.UnreadSize())
		case "seqs":
			fmt.Fprintf(w, "%d %d %d\n", l.FirstSeq(), l.NextSeq(), l.ClearSeq())
		case "kmsg":
			rec, ok := l.Lookup(uint64(n(1)))
			fmt.Fprintf(w, "%v %d %q\n", ok, rec.Seq, rec.AppendKmsg(nil))
		case "levels":
			fmt.Fprintf(w, "%v\n", l.Levels())
		case "console":
			fmt.Fprintf(w, "%v\n", l.SetConsoleLevel(n(1)))
		case "off":
			l.ConsoleOff()
		case "on":
			l.ConsoleOn()
		case "clear":
			l.Clear()
		default:
			return fmt.Errorf("unknown op %q", op)
		}
	}
	return nil
}
