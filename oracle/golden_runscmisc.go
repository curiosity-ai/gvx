package main

// Golden data for runsc/autoplatform (through a package copy, see
// oracle/autoplatformshadow), runsc/cmd/util, and runsc/donation. Each case
// is one JSON object per line.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/cmd/util"
	"z.gfire.dev/gvx/runsc/donation"
	"z.gfire.dev/gvx/runsc/specutils"
)

func init() {
	registerGolden("autoplatform", func(dir string) error {
		if err := runPackageShadow("runsc/autoplatform", "autoplatform", "autoplatformshadow", filepath.Join(dir, "autoplatform.txt")); err != nil {
			return err
		}
		// platformdesc_amd64.go adds slimvm; without it the shadow lists
		// the platforms of arm64 hosts.
		return runOSShadow(osShadow{
			src:     "pkg/sentry/platform/platformdesc",
			pkg:     "platformdesc",
			files:   []string{"platformdesc.go"},
			drop:    []string{"Desc.OpenDevice"},
			emitDir: "platformdescarm64shadow",
		}, filepath.Join(dir, "platformdesc_arm64.txt"))
	})
	registerGolden("runscutil", goldenRunscUtil)
	registerGolden("donation", goldenDonation)
}

type miscLine struct {
	Op    string     `json:"op"`
	Args  []string   `json:"args,omitempty"`
	Setup [][]string `json:"setup,omitempty"`
	Out   string     `json:"out"`
	Err   string     `json:"err,omitempty"`
}

// writeFixture creates the entries {"d", path} and {"f", path, content}
// under root.
func writeFixture(root string, fx [][]string) error {
	for _, e := range fx {
		p := filepath.Join(root, e[1])
		if e[0] == "d" {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(e[2]), 0o644); err != nil {
			return err
		}
	}
	return nil
}

var jsonTime = regexp.MustCompile(`"time":"[^"]*"`)

func goldenRunscUtil(dir string) error {
	oldTarget := log.Log()
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	defer log.SetTarget(oldTarget.Emitter)
	return createText(filepath.Join(dir, "util.txt"), func(w *bufio.Writer) {
		line := func(v miscLine) { writeJSONLine(w, v) }
		pciCases := []struct {
			dir string
			fx  [][]string
		}{
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "0x1ae0\n"}, {"f", "0000:00:04.0/device", "0x005e\n"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "0x1ae0"}, {"f", "0000:00:04.0/device", "0x0063\x00"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "1AE0"}, {"f", "0000:00:04.0/device", "0x0056"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "0x10de"}, {"f", "0000:00:04.0/device", "0x005e"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "0x1ae0"}, {"f", "0000:00:04.0/device", "0x9999"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "zz"}, {"f", "0000:00:04.0/device", "0x005e"}}},
			{"0000:00:04.0", [][]string{{"f", "0000:00:04.0/vendor", "0x1ae0"}}},
			{"00000:00:04.0", [][]string{{"f", "00000:00:04.0/vendor", "0x1ae0"}, {"f", "00000:00:04.0/device", "0x005e"}}},
			{"0000:0000:04.10", [][]string{{"f", "0000:0000:04.10/vendor", "0x1ae0"}, {"f", "0000:0000:04.10/device", "0x005e"}}},
			{"x0000:00:04.0", [][]string{{"f", "x0000:00:04.0/vendor", "0x1ae0"}, {"f", "x0000:00:04.0/device", "0x005e"}}},
			{"pci0000:00", nil},
			{"0000:00:04.0", nil},
		}
		allowed := map[uint64]struct{}{0x5e: {}, 0x63: {}}
		for _, c := range pciCases {
			tmp, err := os.MkdirTemp("", "gvx-util-")
			if err != nil {
				panic(err)
			}
			if err := writeFixture(tmp, c.fx); err != nil {
				panic(err)
			}
			got := util.IsPCIDeviceDirTPU(filepath.Join(tmp, c.dir), allowed)
			os.RemoveAll(tmp)
			line(miscLine{Op: "IsPCIDeviceDirTPU", Args: []string{c.dir}, Setup: c.fx, Out: fmt.Sprint(got)})
		}
		for _, p := range []string{"/dev/null", "/dev/accel99999", "/dev/accel", "/dev/accel4294967296", "/dev/vfio/99999"} {
			ok, err := util.IsTPUDeviceValid(p)
			e := ""
			if err != nil {
				e = err.Error()
			}
			line(miscLine{Op: "IsTPUDeviceValid", Args: []string{p}, Out: fmt.Sprint(ok), Err: e})
		}
		var buf bytes.Buffer
		util.ErrorLogger = &buf
		stderr := os.Stderr
		os.Stderr, _ = os.Open(os.DevNull)
		status := util.Errorf("bad %s <&> %d", "thing", 7)
		os.Stderr = stderr
		util.ErrorLogger = nil
		line(miscLine{Op: "Errorf", Out: fmt.Sprintf("%d %s", status, jsonTime.ReplaceAllString(buf.String(), `"time":"T"`))})
		id, spec, err := (&util.InternalSubCommand{}).FetchSpec(nil, nil)
		line(miscLine{Op: "InternalSubCommand", Out: fmt.Sprintf("%q %v %v", id, spec == nil, err)})
	})
}

func goldenDonation(dir string) error {
	oldTarget := log.Log()
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	defer log.SetTarget(oldTarget.Emitter)
	tmp, err := os.MkdirTemp("", "gvx-donation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	open := func(name string) *os.File {
		f, err := os.Create(filepath.Join(tmp, name))
		if err != nil {
			panic(err)
		}
		return f
	}
	return createText(filepath.Join(dir, "donation.txt"), func(w *bufio.Writer) {
		line := func(v miscLine) { writeJSONLine(w, v) }
		cmdState := func(cmd *execCmdView) string {
			var names []string
			for _, f := range cmd.files {
				names = append(names, filepath.Base(f.Name()))
			}
			return jsonOf(cmd.args) + " " + jsonOf(names)
		}
		var a donation.Agency
		f1, f2, f3 := open("f1"), open("f2"), open("f3")
		a.Donate("one", f1, nil, f2)
		a.DonateAndClose("three", f3)
		a.DonateAndClose("none")
		if err := a.DonateLogFile("empty", "", os.O_WRONLY, nil); err != nil {
			panic(err)
		}
		opts := &specutils.LogFileOpts{Command: "boot", Timestamp: time.Date(2025, 1, 2, 3, 4, 5, 6000, time.UTC)}
		if err := a.DonateDebugLogFile("debug-log", tmp+"/logs/", opts); err != nil {
			panic(err)
		}
		if err := a.DonateDebugLogFile("empty-debug", "", opts); err != nil {
			panic(err)
		}
		cmd := newExecCmdView("runsc", "boot")
		next := cmd.transfer(&a, 3)
		line(miscLine{Op: "Transfer", Out: fmt.Sprintf("%d %s", next, cmdState(cmd))})
		next = cmd.transfer(&a, next)
		line(miscLine{Op: "Transfer.again", Out: fmt.Sprintf("%d %s", next, cmdState(cmd))})
		next = cmd.custom(next, map[int]*os.File{9: open("custom")})
		line(miscLine{Op: "DonateAndTransferCustomFiles", Out: fmt.Sprintf("%d %s", next, cmdState(cmd))})
		a.Close()
		_, e1 := f1.Stat()
		_, e3 := f3.Stat()
		line(miscLine{Op: "Close", Out: fmt.Sprintf("%v %v", e1 == nil, e3 == nil)})
		logs, _ := os.ReadDir(filepath.Join(tmp, "logs"))
		var names []string
		for _, l := range logs {
			names = append(names, l.Name())
		}
		sort.Strings(names)
		line(miscLine{Op: "DebugLogFile", Out: strings.Join(names, " ")})
	})
}

// execCmdView wraps the exec.Cmd fields that donation edits.
type execCmdView struct {
	args  []string
	files []*os.File
}

func newExecCmdView(args ...string) *execCmdView { return &execCmdView{args: args} }

func (c *execCmdView) transfer(a *donation.Agency, next int) int {
	cmd := execCommand(c)
	n := a.Transfer(cmd, next)
	c.args, c.files = cmd.Args, cmd.ExtraFiles
	return n
}

func (c *execCmdView) custom(next int, files map[int]*os.File) int {
	cmd := execCommand(c)
	n := donation.DonateAndTransferCustomFiles(cmd, next, files)
	c.args, c.files = cmd.Args, cmd.ExtraFiles
	return n
}

func execCommand(c *execCmdView) *exec.Cmd {
	cmd := exec.Command(c.args[0], c.args[1:]...)
	cmd.Args = append([]string(nil), c.args...)
	cmd.ExtraFiles = append([]*os.File(nil), c.files...)
	return cmd
}
