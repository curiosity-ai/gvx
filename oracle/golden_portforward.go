package main

// Golden data for runsc/boot/portforward: a real Proxy between scripted
// connections.
//
//	proxy <reads> <caps> <to writes> <hex data written to "to"> <closes of to> <closes of from>
//
// reads lists the chunk sizes that "from" returns ("x" for an error), then
// "from" returns EOF. caps lists the most bytes each Write of "to" accepts
// (0 for a zero-byte write, -1 for an error); later writes take everything.
// "to" never has data: its Read waits for the cancel signal. to writes
// lists the length of each Write call and the bytes it took.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/runsc/boot/portforward"
)

func init() {
	registerGolden("portforward", goldenPortforward)
}

type portforwardConn struct {
	name   string
	mu     sync.Mutex
	reads  []string
	caps   []int
	next   byte
	writes []string
	data   []byte
	closes int
}

func (c *portforwardConn) Name() string { return c.name }

func (c *portforwardConn) Read(ctx context.Context, buf []byte, cancel <-chan struct{}) (int, error) {
	c.mu.Lock()
	if len(c.reads) == 0 {
		c.mu.Unlock()
		if c.name == "to" {
			<-cancel
		}
		return 0, io.EOF
	}
	r := c.reads[0]
	c.reads = c.reads[1:]
	c.mu.Unlock()
	if r == "x" {
		return 0, errors.New("scripted read error")
	}
	n, _ := strconv.Atoi(r)
	for i := 0; i < n; i++ {
		buf[i] = c.next
		c.next++
	}
	return n, nil
}

func (c *portforwardConn) Write(ctx context.Context, buf []byte, cancel <-chan struct{}) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := len(buf)
	if len(c.caps) > 0 {
		cp := c.caps[0]
		c.caps = c.caps[1:]
		if cp < 0 {
			c.writes = append(c.writes, fmt.Sprintf("%d:err", len(buf)))
			return 0, errors.New("scripted write error")
		}
		m = min(m, cp)
	}
	c.writes = append(c.writes, fmt.Sprintf("%d:%d", len(buf), m))
	c.data = append(c.data, buf[:m]...)
	return m, nil
}

func (c *portforwardConn) Close(ctx context.Context) {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()
}

func goldenPortforward(dir string) error {
	cases := []struct{ reads, caps string }{
		{"5", "-"},
		{"3,0,4", "2,1,0"},
		{"16384,1", "100000,1000"},
		{"7", "-1"},
		{"2,x,9", "-"},
		{"-", "-"},
		{"10,10", "3,3,3,0"},
	}
	return createText(filepath.Join(dir, "proxy.txt"), func(w *bufio.Writer) {
		for _, c := range cases {
			from := &portforwardConn{name: "from"}
			if c.reads != "-" {
				from.reads = strings.Split(c.reads, ",")
			}
			to := &portforwardConn{name: "to"}
			if c.caps != "-" {
				for _, s := range strings.Split(c.caps, ",") {
					n, _ := strconv.Atoi(s)
					to.caps = append(to.caps, n)
				}
			}
			p := portforward.NewProxy(portforward.ProxyPair{To: to, From: from}, "cid")
			done := make(chan struct{})
			p.AddCleanup(func() { close(done) })
			p.Start(context.Background())
			<-done
			p.Close()
			ws := strings.Join(to.writes, ",")
			if ws == "" {
				ws = "-"
			}
			fmt.Fprintf(w, "proxy %s %s %s %s %d %d\n", c.reads, c.caps, ws, urpcHex(to.data), to.closes, from.closes)
		}
	})
}
