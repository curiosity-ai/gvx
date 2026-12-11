//go:build ignore

// This file is not part of the oracle build. oracle/golden_runscmisc.go
// copies it next to the sources of .references/runsc/autoplatform into a
// temporary main package, so it reaches the unexported helpers.

package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform/platformdesc"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/flag"
)

type apLine struct {
	Op   string   `json:"op"`
	Args []string `json:"args,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(v apLine) {
		b, _ := json.Marshal(v)
		w.Write(b)
		w.WriteByte('\n')
	}
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})

	for _, s := range []string{
		"", "flags\t\t: fpu vme hypervisor\n", "flags : fpu vme\nflags : hypervisor\n", "processor : 0\nflags: hypervisorx\n",
		"cpu flags: hypervisor\n", "Features\t: fp asimd\n", "flags\n", "xflags: hypervisor\nflags hypervisor",
	} {
		line(apLine{Op: "hypervisorFlagSet", Args: []string{s}, Out: strconv.FormatBool(hypervisorFlagSet(s))})
	}
	bios := func(size int, ext2 byte) []byte {
		b := make([]byte, size)
		b[0], b[1] = 0, byte(size)
		if size > 0x13 {
			b[0x13] = ext2
		}
		return append(b, 0, 0)
	}
	other := func(typ byte, strs string) []byte {
		b := []byte{typ, 4, 0, 0}
		b = append(b, []byte(strs)...)
		return append(b, 0, 0)
	}
	tables := [][]byte{
		nil,
		{1, 2, 3},
		bios(0x18, 0x10),
		bios(0x18, 0x0f),
		bios(0x13, 0xff),
		append(other(1, "abc\x00def"), bios(0x18, 0x10)...),
		append(other(2, ""), bios(0x18, 0x00)...),
		{0, 3, 0, 0},
		{0, 0x30, 0, 0},
		[]byte{1, 4, 0, 0, 'x'},
		append(other(4, "a"), other(5, "b")...),
	}
	for _, t := range tables {
		line(apLine{Op: "smbiosVMBitSet", Args: []string{hex.EncodeToString(t)}, Out: strconv.FormatBool(smbiosVMBitSet(t))})
	}
	for _, env := range []hostEnv{{}, {inVM: true}, {hasNvidiaGPU: true}, {true, true}} {
		line(apLine{Op: "hostEnv", Out: env.String()})
	}

	// choosePlatform with fake device and probe functions. Each case names
	// the platforms whose probe fails.
	type chooseCase struct {
		inVM, gpu bool
		devices   map[string]string
		fail      []string
	}
	cases := []chooseCase{
		{},
		{inVM: true},
		{gpu: true},
		{fail: []string{"kvm"}},
		{fail: []string{"kvm", "systrap"}},
		{inVM: true, fail: []string{"systrap"}},
		{devices: map[string]string{"kvm": "/dev/kvm2", "systrap": "/dev/x"}},
		{devices: map[string]string{"kvm": "/dev/kvm2"}, fail: []string{"kvm"}},
	}
	for _, c := range cases {
		var probed []string
		probe := func(p autoPlatform) error {
			probed = append(probed, p.name+"@"+p.device)
			for _, n := range c.fail {
				if n == p.name {
					return errors.New("probe failed for " + p.name)
				}
			}
			return nil
		}
		deviceFor := func(name string) string { return c.devices[name] }
		name, device, skipped := choosePlatform(hostEnv{inVM: c.inVM, hasNvidiaGPU: c.gpu}, deviceFor, probe)
		args := []string{strconv.FormatBool(c.inVM), strconv.FormatBool(c.gpu), jsonOf(c.devices), strings.Join(c.fail, ",")}
		line(apLine{Op: "choosePlatform", Args: args, Out: fmt.Sprintf("%q %q %s %s", name, device, jsonOf(skipped), jsonOf(probed))})
	}

	tmp, err := os.CreateTemp("", "gvx-autoplatform-")
	if err != nil {
		panic(err)
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	for _, p := range []autoPlatform{{name: "bogus"}, {name: "systrap"}, {name: "kvm", device: "/nonexistent/dev/kvm"}, {name: "kvm", device: tmp.Name()}, {name: "ptrace", device: "/nonexistent/x"}} {
		err := probePlatform(p)
		msg := ""
		if err != nil {
			msg = strings.ReplaceAll(err.Error(), tmp.Name(), "$TMP")
		}
		dev := strings.ReplaceAll(p.device, tmp.Name(), "$TMP")
		line(apLine{Op: "probePlatform", Args: []string{p.name, dev}, Err: msg})
	}
	line(apLine{Op: "platformdesc.List", Out: strings.Join(platformdesc.List(), " ")})
	for _, n := range []string{"kvm", "ptrace", "systrap", "slimvm", "bogus"} {
		d, err := platformdesc.Lookup(n)
		e := ""
		if err != nil {
			e = err.Error()
		}
		line(apLine{Op: "platformdesc.Lookup", Args: []string{n}, Out: fmt.Sprintf("%q %t %t", d.Device, d.Requirements.RequiresCapSysPtrace, d.Requirements.FrequentHostThreadWakeups), Err: e})
	}

	specsJSON := []string{`null`, `{}`, `{"linux":{"devices":[{"path":"/dev/nvidiactl"}]}}`, `{"annotations":{"dev.gvisor.internal.nvproxy":"true"}}`}
	for _, sj := range specsJSON {
		for _, args := range [][]string{nil, {"--nvproxy"}} {
			var spec *specs.Spec
			json.Unmarshal([]byte(sj), &spec)
			line(apLine{Op: "usesNvidiaGPU", Args: append([]string{sj}, args...), Out: strconv.FormatBool(usesNvidiaGPU(spec, newConf(args)))})
		}
	}
	// Resolve leaves explicit platforms alone.
	conf := newConf([]string{"--platform=systrap", "--platform_device_path=/d"})
	rerr := Resolve(conf, nil)
	e := ""
	if rerr != nil {
		e = rerr.Error()
	}
	line(apLine{Op: "Resolve", Out: conf.Platform + " " + conf.PlatformDevicePath, Err: e})

	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}

func newConf(args []string) *config.Config {
	fs := flag.NewFlagSet("runsc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		panic(err)
	}
	c, err := config.NewFromFlags(fs)
	if err != nil {
		panic(err)
	}
	return c
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}
