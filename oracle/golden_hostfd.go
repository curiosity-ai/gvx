package main

// Golden data for pkg/sentry/hostfd: random reads and writes against a
// temporary file. Every input the driver draws is printed.
//
//	const <name> <value>
//	<op> <flags> <offset> <seek> <specs> <n> <err> <pos> <hash>
//
// op is rd (Preadv2), wr (Pwritev2), rf (ReadFullToBlocks on a
// ReadWriterAt), or wf (WriteFullFromBlocks). seek is the file offset set
// before the call, or -1. specs lists <off>:<len> blocks over a 2048-byte
// buffer; "x<k>" means k one-byte blocks starting at 0. Reads print the
// sha256 of the buffer; writes print the file size and the sha256 of the
// file. err is nil, EOF, or an errno number.

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/hostfd"
)

func init() { registerGolden("hostfd", goldenHostfd) }

const hostfdBufSize = 2048

func hostfdErr(err error) string {
	var e syscall.Errno
	switch {
	case err == nil:
		return "nil"
	case err == io.EOF:
		return "EOF"
	case errors.As(err, &e):
		return fmt.Sprint(int(e))
	default:
		return "other:" + strings.ReplaceAll(err.Error(), " ", "_")
	}
}

// hostfdSpecs draws a block layout and returns its text form and blocks.
func hostfdSpecs(r *rand.Rand, buf []byte) (string, []safemem.Block) {
	if r.IntN(12) == 0 {
		k := 1025 + r.IntN(200)
		blocks := make([]safemem.Block, k)
		for i := range blocks {
			blocks[i] = safemem.BlockFromSafeSlice(buf[i : i+1])
		}
		return fmt.Sprintf("x%d", k), blocks
	}
	k := 1
	if r.IntN(3) != 0 {
		k = 2 + r.IntN(5)
	}
	var parts []string
	var blocks []safemem.Block
	off := 0
	for i := 0; i < k; i++ {
		off += r.IntN(64)
		n := 1 + r.IntN(400)
		if off+n > len(buf) {
			break
		}
		parts = append(parts, fmt.Sprintf("%d:%d", off, n))
		blocks = append(blocks, safemem.BlockFromSafeSlice(buf[off:off+n]))
		off += n
	}
	return strings.Join(parts, ","), blocks
}

func goldenHostfd(dir string) error {
	tmp, err := os.MkdirTemp("", "gvx-hostfd-golden-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f, err := os.OpenFile(filepath.Join(tmp, "data"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	init := make([]byte, 4096)
	for i := range init {
		init[i] = byte(i*31 + 7)
	}
	if _, err := f.Write(init); err != nil {
		return err
	}
	fd := int32(f.Fd())
	r := rand.New(rand.NewPCG(41, 42))
	buf := make([]byte, hostfdBufSize)
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "const MaxReadWriteIov %d\n", hostfd.MaxReadWriteIov)
		fmt.Fprintf(w, "const MaxSendRecvMsgIov %d\n", hostfd.MaxSendRecvMsgIov)
		for i := 0; i < 400; i++ {
			op := []string{"rd", "wr", "rf", "wf"}[r.IntN(4)]
			var flags uint32
			if r.IntN(10) == 0 {
				flags = 0x80000000 // not a valid RWF_* flag: EOPNOTSUPP
			}
			off := int64(-1)
			seek := int64(-1)
			if r.IntN(3) == 0 {
				seek = int64(r.IntN(4400))
				if _, err := syscall.Seek(int(fd), seek, io.SeekStart); err != nil {
					panic(err)
				}
			} else {
				off = int64(r.IntN(4400))
			}
			read := op == "rd" || op == "rf"
			for j := range buf {
				if read {
					buf[j] = 0xcc
				} else {
					buf[j] = byte(j*7 + 1)
				}
			}
			specs, blocks := hostfdSpecs(r, buf)
			bs := safemem.BlockSeqFromSlice(blocks)
			var n uint64
			var err error
			switch op {
			case "rd":
				n, err = hostfd.Preadv2(fd, bs, off, flags)
			case "wr":
				n, err = hostfd.Pwritev2(fd, bs, off, flags)
			case "rf":
				rw := hostfd.GetReadWriterAt(fd, off, flags)
				n, err = safemem.ReadFullToBlocks(rw.ReadToBlocks, bs)
				hostfd.PutReadWriterAt(rw)
			case "wf":
				rw := hostfd.GetReadWriterAt(fd, off, flags)
				n, err = safemem.WriteFullFromBlocks(rw.WriteFromBlocks, bs)
				hostfd.PutReadWriterAt(rw)
			}
			pos, perr := syscall.Seek(int(fd), 0, io.SeekCurrent)
			if perr != nil {
				panic(perr)
			}
			var hash string
			if read {
				hash = fmt.Sprintf("%x", sha256.Sum256(buf))
			} else {
				content, err := os.ReadFile(f.Name())
				if err != nil {
					panic(err)
				}
				hash = fmt.Sprintf("%d:%x", len(content), sha256.Sum256(content))
			}
			fmt.Fprintf(w, "%s %d %d %d %s %d %s %d %s\n", op, flags, off, seek, specs, n, hostfdErr(err), pos, hash)
		}
		// A closed descriptor fails on both paths.
		bad := int32(-1)
		one := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:8]))
		two := safemem.BlockSeqFromSlice([]safemem.Block{safemem.BlockFromSafeSlice(buf[:8]), safemem.BlockFromSafeSlice(buf[16:24])})
		for _, c := range []struct {
			name string
			bs   safemem.BlockSeq
		}{{"one", one}, {"two", two}} {
			n, err := hostfd.Preadv2(bad, c.bs, 0, 0)
			fmt.Fprintf(w, "bad rd %s %d %s\n", c.name, n, hostfdErr(err))
			n, err = hostfd.Pwritev2(bad, c.bs, -1, 0)
			fmt.Fprintf(w, "bad wr %s %d %s\n", c.name, n, hostfdErr(err))
		}
	})
}
