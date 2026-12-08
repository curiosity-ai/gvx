package main

// Golden data for runsc/config: flag parsing into a Config, validation,
// ToFlags, overrides, bundles, deprecated-flag warnings, and the flag value
// types. Each case is one JSON object per line.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"

	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/flag"
)

func init() { registerGolden("runscconfig", goldenRunscConfig) }

// configXDGRuntimeDir is the XDG_RUNTIME_DIR the cases run with; the C#
// test sets the same value.
const configXDGRuntimeDir = "/run/user/4242"

// configDump renders every flag field of c as name=value, in field order,
// with the getVal rules of runsc/config/flags.go.
func configDump(c *config.Config) []string {
	var out []string
	v := reflect.ValueOf(c).Elem()
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		name, ok := t.Field(i).Tag.Lookup("flag")
		if !ok {
			continue
		}
		f := v.Field(i)
		var s string
		if str, ok := f.Addr().Interface().(fmt.Stringer); ok {
			s = str.String()
		} else {
			switch f.Kind() {
			case reflect.Bool:
				s = strconv.FormatBool(f.Bool())
			case reflect.Int, reflect.Int64:
				s = strconv.FormatInt(f.Int(), 10)
			case reflect.Uint, reflect.Uint64:
				s = strconv.FormatUint(f.Uint(), 10)
			case reflect.String:
				s = f.String()
			default:
				panic("kind " + f.Kind().String())
			}
		}
		out = append(out, name+"="+s)
	}
	return out
}

// configDerived renders the results of the Config helpers.
func configDerived(c *config.Config) map[string]string {
	m := map[string]string{
		"SharedRoot":       c.SharedRoot(),
		"UseNetworkProxy":  strconv.FormatBool(c.UseNetworkProxy()),
		"DeviceKVM":        c.PlatformDeviceFor("kvm"),
		"DeviceSystrap":    c.PlatformDeviceFor("systrap"),
		"HostUDS.Open":     strconv.FormatBool(c.HostUDS.AllowOpen()),
		"HostUDS.Create":   strconv.FormatBool(c.HostUDS.AllowCreate()),
		"CreationImplicit": strconv.FormatBool(c.SandboxCreationCPUPolicy.Implicit()),
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				m["GetHostUDS"] = fmt.Sprint("panic: ", r)
			}
		}()
		m["GetHostUDS"] = c.GetHostUDS().String()
	}()
	func() {
		defer func() {
			if r := recover(); r != nil {
				m["GetOverlay2"] = fmt.Sprint("panic: ", r)
			}
		}()
		m["GetOverlay2"] = c.GetOverlay2().String()
	}()
	if se, ok := c.CLIStateEngine(); ok {
		m["CLIStateEngine"] = se.String()
	}
	for _, n := range []string{"debug", "root", "state-engine", "network"} {
		m["Explicit."+n] = strconv.FormatBool(c.IsFlagExplicitlySet(n))
	}
	return m
}

func sortedFlags(c *config.Config) []string {
	f := c.ToFlags()
	sort.Strings(f)
	return f
}

type configParseCase struct {
	Args        []string          `json:"args"`
	ParseError  string            `json:"parse_error,omitempty"`
	ConfigError string            `json:"config_error,omitempty"`
	Dump        []string          `json:"dump,omitempty"`
	ToFlags     []string          `json:"to_flags,omitempty"`
	Derived     map[string]string `json:"derived,omitempty"`
}

func configNewFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("runsc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config.RegisterFlags(fs)
	return fs
}

func configParse(args []string) (*config.Config, *flag.FlagSet, configParseCase) {
	c := configParseCase{Args: args}
	fs := configNewFlagSet()
	if err := fs.Parse(args); err != nil {
		c.ParseError = err.Error()
		return nil, fs, c
	}
	conf, err := config.NewFromFlags(fs)
	if err != nil {
		c.ConfigError = err.Error()
		return nil, fs, c
	}
	c.Dump = configDump(conf)
	c.ToFlags = sortedFlags(conf)
	c.Derived = configDerived(conf)
	return conf, fs, c
}

var configParseArgs = [][]string{
	{},
	{"--root=/r"},
	{"--root", "/r", "--debug", "--debug-log=/tmp/x/", "--strace", "--strace-syscalls=read,write", "--strace-log-size=4096"},
	{"--network=host", "--file-access=shared", "--overlay2=none"},
	{"--network=none", "--host-uds=all", "--host-fifo=open"},
	{"--network=bogus"},
	{"--file-access=weird"},
	{"--overlay2=root:memory"},
	{"--overlay2=all:dir=/tmp/o,size=10M"},
	{"--overlay2=all:dir=rel"},
	{"--overlay2=sub:memory"},
	{"--overlay2=root:memory,size=1,extra"},
	{"--overlay2=root"},
	{"--overlay2=all:self,foo=1"},
	{"--file-access=shared"},
	{"--file-access=shared", "--overlay2=none"},
	{"--overlay"},
	{"--overlay", "--overlay2=none"},
	{"--fsgofer-host-uds"},
	{"--fsgofer-host-uds", "--host-uds=open"},
	{"--num-network-channels=0"},
	{"--num-network-channels=4", "--network-processors-per-channel=2"},
	{"--pause-external-networking", "--network=host"},
	{"--pause-external-networking"},
	{"--network-proxy-path=rel"},
	{"--network-proxy-path=/run/p.sock"},
	{"--network-proxy-path=/run/p.sock", "--network=host"},
	{"--network-proxy-path=/run/p.sock", "--EXPERIMENTAL-xdp=ns"},
	{"--netgofer=proxy"},
	{"--netgofer=proxy-loopback", "--network-proxy-path=/p"},
	{"--netgofer=proxy", "--network=none"},
	{"--netgofer=proxy", "--EXPERIMENTAL-xdp=redirect:eth0"},
	{"--netgofer=weird"},
	{"--rdmaproxy", "--netgofer=proxy"},
	{"--qdisc=tbf"},
	{"--qdisc=tbf", "--qdisc-tbf-rate=1000"},
	{"--qdisc=tbf", "--qdisc-tbf-rate=1000", "--qdisc-tbf-burst=0x10"},
	{"--qdisc-tbf-burst=4294967296"},
	{"--qdisc=none"},
	{"--qdisc=red"},
	{"--profile-block=/b"},
	{"--profile-cpu=/c"},
	{"--profile-heap-rate=-1"},
	{"--profile-heap-rate=5"},
	{"--profile", "--profile-heap-rate=5", "--profile-heap=/h", "--profile-mutex=/m", "--profile-gc-interval=1m30s"},
	{"--profile-heap=/h"},
	{"--profile-mutex=/m"},
	{"--profiling-metrics=a,b"},
	{"--profiling-metrics=a,b", "--profiling-metrics-log=-", "--profiling-metrics-rate-us=50"},
	{"--nvproxy-allowed-driver-capabilities=all"},
	{"--nvproxy-allowed-driver-capabilities=compute,video,graphics"},
	{"--nvproxy-allowed-driver-capabilities=compute,bogus"},
	{"--nvproxy-allowed-driver-capabilities=display"},
	{"--nvproxy-allowed-driver-capabilities=display,compat32,compute"},
	{"--platform=auto", "--platform_device_path=/dev/kvm"},
	{"--platform=auto", "--platform_device_path=kvm=/dev/kvm2,systrap=/dev/x"},
	{"--platform_device_path=/dev/kvm"},
	{"--platform_device_path=kvm="},
	{"--platform_device_path=kvm=/a,kvm=/b"},
	{"--platform=kvm", "--platform_device_path=kvm=/dev/kvm3"},
	{"--ref-leak-mode=log-names"},
	{"--ref-leak-mode=panic"},
	{"--ref-leak-mode=log-traces"},
	{"--signal-unkillable-policy=linux", "--landlock=enabled", "--state-engine=wire"},
	{"--signal-unkillable-policy=bad"},
	{"--landlock=maybe"},
	{"--state-engine=graph"},
	{"--state-engine=json"},
	{"--host-settings=check_mandatory"},
	{"--host-settings=adjust", "--restore-spec-validation=warning"},
	{"--host-settings=enforce", "--restore-spec-validation=ignore"},
	{"--host-settings=nope"},
	{"--restore-spec-validation=strict"},
	{"--sidecar-release-enforcement-policy=never"},
	{"--sidecar-release-enforcement-policy=Always"},
	{"--sidecar-release-enforcement-policy=sometimes"},
	{"--sandbox-creation-cpu-policy=2500m"},
	{"--sandbox-creation-cpu-policy=3.5x"},
	{"--sandbox-lifecycle-cpu-policy=max(2x,1500m,3x,500m)"},
	{"--sandbox-lifecycle-cpu-policy=max(uncapped,2x)"},
	{"--sandbox-lifecycle-cpu-policy=0.5x"},
	{"--sandbox-lifecycle-cpu-policy=1x"},
	{"--sandbox-lifecycle-cpu-policy=max()"},
	{"--sandbox-lifecycle-cpu-policy=max(2x"},
	{"--sandbox-lifecycle-cpu-policy=-5m"},
	{"--sandbox-lifecycle-cpu-policy=infx"},
	{"--sandbox-lifecycle-cpu-policy=fast"},
	{"--sandbox-creation-cpu-policy=uncapped"},
	{"--gofer-network-namespace=host"},
	{"--gofer-network-namespace=/proc/1/ns/net"},
	{"--gofer-network-namespace=bad"},
	{"--in-sandbox-cgroup=v2", "--tcp-delayed-ack=disabled", "--inode-numbers=virtual", "--character-device-policy=passthrough"},
	{"--in-sandbox-cgroup=v3"},
	{"--tcp-delayed-ack=maybe"},
	{"--inode-numbers=random"},
	{"--character-device-policy=prefer-emulated", "--tar-timestamp-resolution=nanoseconds"},
	{"--character-device-policy=host"},
	{"--tar-timestamp-resolution=ms"},
	{"--EXPERIMENTAL-xdp=tunnel:veth0"},
	{"--EXPERIMENTAL-xdp=redirect:"},
	{"--EXPERIMENTAL-xdp=a:b:c"},
	{"--EXPERIMENTAL-xdp=off"},
	{"--control-rpc-stop-timeout=0", "--profile-gc-interval=2h"},
	{"--control-rpc-stop-timeout=soon"},
	{"--fdlimit=1024", "--dcache=100", "--panic-signal=12", "--dump-goroutines-signal=10"},
	{"--strace-log-size=-1"},
	{"--qdisc-tbf-rate=0x"},
	{"--shared-root=/shared", "--root=/r"},
	{"--alsologtostderr", "--rootless", "--TESTONLY-unsafe-nonroot", "--TESTONLY-test-name-env=TEST"},
	{"--sidecar-usage-policy=strict", "--vfs2=false", "--buffer-pooling"},
	{"--sidecar-usage-policy=legacy_deprecated_slow_embedded_fallback"},
	{"--sidecar-usage-policy=lax"},
	{"--no-such-flag"},
	{"-h"},
	{"--debug=maybe"},
	{"--directfs=false", "--app-huge-pages=false", "--oci-seccomp=false", "--gso=0", "--software-gso=f"},
	{"--log-format=json", "--debug-log-format=json-k8s", "--traceback=all", "--watchdog-action=panic"},
	{"positional", "--debug"},
	{"--allow-flag-override", "--allow-suid", "--kvm-use-cpu-nums", "--allow-rootfs-tar-annotation"},
}

type configOverrideStep struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Force bool   `json:"force"`
	Error string `json:"error,omitempty"`
}

type configOverrideCase struct {
	Args     []string             `json:"args"`
	Steps    []configOverrideStep `json:"steps"`
	Validate string               `json:"validate,omitempty"`
	Dump     []string             `json:"dump"`
	ToFlags  []string             `json:"to_flags"`
}

type configBundleCase struct {
	Args     []string `json:"args"`
	Bundles  []string `json:"bundles"`
	Error    string   `json:"error,omitempty"`
	Validate string   `json:"validate,omitempty"`
	Dump     []string `json:"dump,omitempty"`
	ToFlags  []string `json:"to_flags,omitempty"`
}

type configValueCase struct {
	Type   string `json:"type"`
	Input  string `json:"input"`
	Error  string `json:"error,omitempty"`
	String string `json:"string,omitempty"`
	Extra  string `json:"extra,omitempty"`
}

func writeJSONLines[T any](path string, cases []T) error {
	return createText(path, func(w *bufio.Writer) {
		for _, c := range cases {
			b, err := json.Marshal(c)
			if err != nil {
				panic(err)
			}
			w.Write(b)
			w.WriteByte('\n')
		}
	})
}

func goldenRunscConfig(dir string) error {
	prev, had := os.LookupEnv("XDG_RUNTIME_DIR")
	os.Setenv("XDG_RUNTIME_DIR", configXDGRuntimeDir)
	defer func() {
		if had {
			os.Setenv("XDG_RUNTIME_DIR", prev)
		} else {
			os.Unsetenv("XDG_RUNTIME_DIR")
		}
	}()

	var parses []configParseCase
	for _, args := range configParseArgs {
		_, _, c := configParse(args)
		parses = append(parses, c)
	}
	if err := writeJSONLines(filepath.Join(dir, "parse.txt"), parses); err != nil {
		return err
	}

	// The zero Config and a literal Config were not built from a FlagSet.
	zero := &config.Config{}
	lit := &config.Config{RootDir: "/lit", Debug: true, NumNetworkChannels: 1, Platform: "systrap", HostUDS: config.HostUDSCreate}
	var lits []configParseCase
	for _, c := range []*config.Config{zero, lit} {
		lits = append(lits, configParseCase{Dump: configDump(c), ToFlags: sortedFlags(c), Derived: configDerived(c)})
		if err := c.Validate(); err != nil {
			lits[len(lits)-1].ConfigError = err.Error()
		}
	}
	if err := writeJSONLines(filepath.Join(dir, "literal.txt"), lits); err != nil {
		return err
	}

	overrides := []struct {
		args  []string
		steps []configOverrideStep
	}{
		{nil, []configOverrideStep{{Name: "debug", Value: "true"}, {Name: "strace", Value: "1"}, {Name: "debug-command", Value: "create,start"}}},
		{nil, []configOverrideStep{{Name: "platform", Value: "kvm"}, {Name: "platform", Value: "kvm", Force: true}}},
		{[]string{"--allow-flag-override"}, []configOverrideStep{{Name: "platform", Value: "ptrace"}, {Name: "network", Value: "host"}}},
		{nil, []configOverrideStep{{Name: "no-such", Value: "1"}, {Name: "no-such", Value: "1", Force: true}}},
		{nil, []configOverrideStep{{Name: "overlay2", Value: "all:memory"}, {Name: "overlay2", Value: "all:dir=/x"}, {Name: "overlay2", Value: "bad"}, {Name: "overlay2", Value: "none"}}},
		{nil, []configOverrideStep{{Name: "oci-seccomp", Value: "false"}, {Name: "oci-seccomp", Value: "yes"}, {Name: "oci-seccomp", Value: "true"}}},
		{nil, []configOverrideStep{{Name: "qdisc", Value: "fifo"}, {Name: "qdisc", Value: "bad"}, {Name: "qdisc", Value: "tbf"}, {Name: "qdisc-tbf-rate", Value: "500"}, {Name: "qdisc-tbf-burst", Value: "0x20"}}},
		{[]string{"--qdisc-tbf-rate=1000", "--qdisc-tbf-burst=64"}, []configOverrideStep{{Name: "qdisc-tbf-rate", Value: "2000"}, {Name: "qdisc-tbf-rate", Value: "999"}, {Name: "qdisc-tbf-burst", Value: "65"}, {Name: "qdisc-tbf-burst", Value: "x"}, {Name: "qdisc", Value: "tbf"}}},
		{nil, []configOverrideStep{{Name: "host-uds", Value: "all"}, {Name: "host-uds", Value: "lots"}, {Name: "in-sandbox-cgroup", Value: "v2"}, {Name: "net-disconnect-ok", Value: "false"}}},
		{nil, []configOverrideStep{{Name: "strace-log-size", Value: "x"}, {Name: "pause-external-networking", Value: "true"}, {Name: "allow-connected-on-save", Value: "true"}, {Name: "reproduce-nftables", Value: "true"}, {Name: "debug-to-user-log", Value: "true"}}},
		{[]string{"--network=host"}, []configOverrideStep{{Name: "pause-external-networking", Value: "true"}}},
		{nil, []configOverrideStep{{Name: "state-engine", Value: "wire", Force: true}, {Name: "sandbox-lifecycle-cpu-policy", Value: "2x", Force: true}, {Name: "profile-gc-interval", Value: "3s", Force: true}}},
		{[]string{"--state-engine=wire"}, []configOverrideStep{{Name: "state-engine", Value: "graph", Force: true}}},
	}
	var ovs []configOverrideCase
	for _, o := range overrides {
		conf, fs, pc := configParse(o.args)
		if conf == nil {
			panic(fmt.Sprintf("override base %v: %s%s", o.args, pc.ParseError, pc.ConfigError))
		}
		oc := configOverrideCase{Args: o.args}
		for _, s := range o.steps {
			if err := conf.Override(fs, s.Name, s.Value, s.Force); err != nil {
				s.Error = err.Error()
			}
			oc.Steps = append(oc.Steps, s)
		}
		if err := conf.Validate(); err != nil {
			oc.Validate = err.Error()
		}
		oc.Dump = configDump(conf)
		oc.ToFlags = sortedFlags(conf)
		ovs = append(ovs, oc)
	}
	if err := writeJSONLines(filepath.Join(dir, "override.txt"), ovs); err != nil {
		return err
	}

	bundleCases := []struct {
		args    []string
		bundles []config.BundleName
	}{
		{nil, []config.BundleName{"experimental-high-performance"}},
		{[]string{"--directfs=false", "--platform=ptrace"}, []config.BundleName{"experimental-high-performance"}},
		{[]string{"--overlay2=root:self"}, []config.BundleName{"experimental-high-performance", "experimental-high-performance"}},
		{nil, []config.BundleName{"no-such-bundle"}},
		{nil, nil},
	}
	var bcs []configBundleCase
	for _, b := range bundleCases {
		conf, fs, pc := configParse(b.args)
		if conf == nil {
			panic(fmt.Sprintf("bundle base %v: %s%s", b.args, pc.ParseError, pc.ConfigError))
		}
		bc := configBundleCase{Args: b.args}
		for _, n := range b.bundles {
			bc.Bundles = append(bc.Bundles, string(n))
		}
		if err := conf.ApplyBundles(fs, b.bundles...); err != nil {
			bc.Error = err.Error()
		}
		if err := conf.Validate(); err != nil {
			bc.Validate = err.Error()
		}
		bc.Dump = configDump(conf)
		bc.ToFlags = sortedFlags(conf)
		bcs = append(bcs, bc)
	}
	// Bundle.Validate, with single-entry bundles so map order cannot matter.
	for _, kv := range [][2]string{{"directfs", "true"}, {"no-such", "1"}, {"network", "bad"}, {"debug", "x"}, {"overlay2", "root:self"}} {
		bc := configBundleCase{Bundles: []string{"validate:" + kv[0] + "=" + kv[1]}}
		if err := (config.Bundle{kv[0]: kv[1]}).Validate(); err != nil {
			bc.Error = err.Error()
		}
		bcs = append(bcs, bc)
	}
	if err := writeJSONLines(filepath.Join(dir, "bundles.txt"), bcs); err != nil {
		return err
	}

	if err := writeJSONLines(filepath.Join(dir, "values.txt"), configValueCases()); err != nil {
		return err
	}

	// WarnOnDeprecatedFlagUsage writes to os.Stderr.
	var warns []configParseCase
	for _, args := range [][]string{{"--vfs2=false", "--debug", "--sidecar-usage-policy=strict"}, {"--fsgofer-host-uds"}, {"--debug"}} {
		fs := configNewFlagSet()
		if err := fs.Parse(args); err != nil {
			panic(err)
		}
		out, err := captureStderr(func() { config.WarnOnDeprecatedFlagUsage(fs) })
		if err != nil {
			return err
		}
		warns = append(warns, configParseCase{Args: args, Dump: []string{out}})
	}
	if err := writeJSONLines(filepath.Join(dir, "deprecated.txt"), warns); err != nil {
		return err
	}

	// The registered flags: name, default, and usage.
	return createText(filepath.Join(dir, "flags.txt"), func(w *bufio.Writer) {
		fs := configNewFlagSet()
		fs.VisitAll(func(f *flag.Flag) {
			b, _ := json.Marshal([]string{f.Name, f.DefValue, f.Usage, strconv.FormatBool(config.IsFlagSafeToOverride(f.Name))})
			w.Write(b)
			w.WriteByte('\n')
		})
	})
}

func captureStderr(fn func()) (string, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	saved := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = saved
	w.Close()
	var b bytes.Buffer
	if _, err := io.Copy(&b, r); err != nil {
		return "", err
	}
	r.Close()
	return b.String(), nil
}

// configValueCases exercises the flag value types directly.
func configValueCases() []configValueCase {
	var out []configValueCase
	set := func(typ string, v interface {
		Set(string) error
		String() string
	}, input string, extra func() string) {
		c := configValueCase{Type: typ, Input: input}
		if err := v.Set(input); err != nil {
			c.Error = err.Error()
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					c.String = fmt.Sprint("panic: ", r)
				}
			}()
			c.String = v.String()
		}()
		if extra != nil {
			c.Extra = extra()
		}
		out = append(out, c)
	}
	for _, in := range []string{"uncapped", "2500m", "1x", "0.9x", "1.5x", "max(3x,2000m)", "max( 2x , 500m )", "max(1x,1m)", "max(uncapped,3x)", "0m", "1e3m", "1e2x", "NaNx", "+Infx", "max(,2x)", "max(2x,)", "2xm", "x", "m", "9223372036854775807m", "9223372036854775808m", "0x10x"} {
		var p config.SandboxCPUPolicy
		set("SandboxCPUPolicy", &p, in, func() string {
			return fmt.Sprintf("enabled=%t implicit=%t q=%d,%d,%d,%d,%d", p.Enabled(), p.Implicit(),
				p.Quota(100000, 100000), p.Quota(50000, 100000), p.Quota(0, 100000), p.Quota(1<<50, 1000), p.Quota(250, 333))
		})
	}
	for _, p := range []config.SandboxCPUPolicy{config.DefaultSandboxCreationCPUPolicy, config.DefaultSandboxLifecycleCPUPolicy, {}} {
		p := p
		out = append(out, configValueCase{Type: "SandboxCPUPolicyDefault", String: p.String(),
			Extra: fmt.Sprintf("enabled=%t implicit=%t q=%d,%d,%d", p.Enabled(), p.Implicit(), p.Quota(100000, 100000), p.Quota(-5, 100000), p.Quota(math.MaxInt64/2, 1))})
	}
	for _, in := range []string{"none", "root:memory", "all:self", "root:self,size=1G", "all:dir=/a/b", "all:dir=/a/b,size=", "root:dir=", "root:", "all:other", "x:memory", "root:memory:extra", "root:memory,sz=1", "root:memory,size=1,size=2", ""} {
		var o config.Overlay2
		set("Overlay2", &o, in, func() string {
			s := fmt.Sprintf("enabled=%t root=%q/%q sub=%q/%q medium=%q", o.Enabled(), o.RootOverlayMedium(), o.RootOverlaySize(), o.SubMountOverlayMedium(), o.SubMountOverlaySize(), o.Medium())
			if o.Medium().IsBackedByAnon() {
				s += " dir=" + o.Medium().HostFileDir()
			}
			return s
		})
	}
	for _, in := range []string{"off", "ns", "redirect:eth0", "tunnel:veth1", "redirect:", "tunnel", "redirect:a:b", "other:x", ""} {
		var x config.XDP
		set("XDP", &x, in, func() string { return fmt.Sprintf("mode=%d iface=%q", x.Mode, x.IfaceName) })
	}
	for _, in := range []string{"memory", "self", "", "dir=/x", "dir=x", "disk"} {
		var m config.OverlayMedium
		set("OverlayMedium", &m, in, func() string { return strconv.FormatBool(m.IsBackedByAnon()) })
	}
	for _, in := range []string{"", "none", "open", "create", "all", "both"} {
		var h config.HostUDS
		set("HostUDS", &h, in, func() string { return fmt.Sprintf("%t,%t", h.AllowOpen(), h.AllowCreate()) })
	}
	for _, in := range []string{"", "none", "open", "close"} {
		var h config.HostFifo
		set("HostFifo", &h, in, func() string { return strconv.FormatBool(h.AllowOpen()) })
	}
	for _, in := range []string{"", "emulated-only", "prefer-emulated", "passthrough", "x"} {
		var p config.CharacterDevicePolicy
		set("CharacterDevicePolicy", &p, in, func() string { return strconv.FormatBool(p.AllowsPassthrough()) })
	}
	for _, in := range []string{"", "off", "proxy", "proxy-loopback", "on"} {
		var n config.NetgoferMode
		set("NetgoferMode", &n, in, func() string { return fmt.Sprintf("%t,%t", n.Enabled(), n.AllowLoopback()) })
	}
	for _, in := range []string{"never", "ALWAYS", "if_release_build", "maybe"} {
		var p config.SidecarReleasePolicy
		set("SidecarReleasePolicy", &p, in, nil)
	}
	for _, in := range []string{"plugin", "sandbox", ""} {
		var n config.NetworkType
		set("NetworkType", &n, in, nil)
	}
	for _, in := range []string{"disabled", "log-names", "panic", "log-traces"} {
		var l refs.LeakMode
		set("LeakMode", &l, in, nil)
	}
	for _, v := range []string{"release-20240101", "release-20240101.3", "gfoo-20240101", "g-20240101.12", "release-2024010", "Release-20240101", "rc-20240101", "release-20240101.x", "0.0.0", ""} {
		out = append(out, configValueCase{Type: "IsReleaseVersion", Input: v, String: strconv.FormatBool(config.IsReleaseVersion(v))})
	}
	return out
}
