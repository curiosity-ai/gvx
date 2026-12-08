package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"runtime"

	"gvx.oracle/gvxctldrive"
)

func init() { register("gvxctl", gvxctlStep) }

// gvxctlStep runs the pkg/gvx/control driver (oracle/gvxctldrive) on this
// host: endpoint scenarios, the errno table, and the client and server
// conversations, each under a "### <name>" header. Linux writes an empty
// file: the oracle's gvxctl step records the same scenarios there.
func gvxctlStep(w *bufio.Writer) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return nil
	}
	sections := []struct {
		name string
		fn   func(buf *bytes.Buffer, dir string) error
	}{
		{"endpoint", func(buf *bytes.Buffer, dir string) error { return gvxctldrive.Endpoint(buf, dir) }},
		{"errno", func(buf *bytes.Buffer, dir string) error { gvxctldrive.Errno(buf); return nil }},
		{"conv", func(buf *bytes.Buffer, dir string) error {
			if err := gvxctldrive.Conversations(buf, dir); err != nil {
				return err
			}
			return gvxctldrive.FDScenario(buf, dir)
		}},
	}
	for _, s := range sections {
		dir, err := os.MkdirTemp("", "gvxctl_")
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		err = s.fn(&buf, dir)
		os.RemoveAll(dir)
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		fmt.Fprintf(w, "### %s\n", s.name)
		w.Write(buf.Bytes())
	}
	return nil
}
