//go:build ignore

package main

// Emitter of the gvxhost golden step (oracle/golden_gvxhost.go): it runs
// openPlatform, probeExecutionBackends, and installHostLockdownBridges of
// pkg/gvx for each host OS over scripted backends. The shadow replaces
// runtime.GOOS with shadowGOOS and the whpx, hvf, hostlockdown, and fd calls
// with the fakes below. Every fake appends to calls.
//
//	open <goos> <requested> <outcome> <lockdown> <allow> calls=<a,b> name=<q> fb=<q> err=<q> unavail=<bool> invalid=<bool>
//	probe <goos> <hw> <stub> <kvm> calls=<a,b> default=<q> avail=<a,b> warn=<q,...> details=<k=q;...> nildetails=<bool>
//	bridge <broker> calls=<a,b>

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

var (
	shadowGOOS string
	calls      []string
	// The outcome of each fake: "ok", "down", or "hinted".
	hwOutcome, stubOutcome, kvmOutcome string
	kvmAvail                           bool
	brokerOn                           bool
)

func fail(what, outcome string) error {
	if outcome == "hinted" {
		return errors.New(what + " down hinted")
	}
	return errors.New(what + " down")
}

type fakePlat struct {
	platform.Platform
	name string
}

func (p *fakePlat) Close() error {
	calls = append(calls, "close "+p.name)
	return nil
}

type fakewhpx_Options struct {
	ThreadInit func() error
}

const (
	fakewhpx_PlatformName = "whpx"
	fakehvf_PlatformName  = "hvf"
)

func fakewhpx_NewWithOptions(o fakewhpx_Options) (*fakePlat, error) {
	calls = append(calls, fmt.Sprintf("whpx(threadinit=%t)", o.ThreadInit != nil))
	if hwOutcome != "ok" {
		return nil, fail("whpx", hwOutcome)
	}
	return &fakePlat{name: "whpx"}, nil
}

func fakehvf_New() (*fakePlat, error) {
	calls = append(calls, "hvf")
	if hwOutcome != "ok" {
		return nil, fail("hvf", hwOutcome)
	}
	return &fakePlat{name: "hvf"}, nil
}

func openSystrap() (platform.Platform, string, error) {
	calls = append(calls, "systrap")
	if stubOutcome != "ok" {
		return nil, "", fail("systrap", stubOutcome)
	}
	return &fakePlat{name: "systrap"}, "systrap", nil
}

func openKVM(lockdown bool) (platform.Platform, string, error) {
	calls = append(calls, fmt.Sprintf("kvm(lockdown=%t)", lockdown))
	if kvmOutcome != "ok" {
		return nil, "", fail("kvm", kvmOutcome)
	}
	return &fakePlat{name: "kvm"}, "kvm", nil
}

func probeStub() (int, error) {
	calls = append(calls, "probestub")
	if stubOutcome != "ok" {
		return 0, fail("stub", stubOutcome)
	}
	return 0, nil
}

func probeKVMInfo() (bool, string) {
	calls = append(calls, "probekvm")
	if kvmAvail {
		return true, "available"
	}
	return false, "open /dev/kvm: no such file or directory"
}

// platformFailureHint stands in for the real hint, which the gvxsdk golden
// pins: it names the OS for errors that say "hinted".
func platformFailureHint(goos string, err error) string {
	if err == nil || !strings.Contains(err.Error(), "hinted") {
		return ""
	}
	return "fix " + goos
}

func fakehostlockdown_BindThread() error { return nil }

type fakeBroker struct{}

func fakehostlockdown_ActiveWindowsFileBroker() *fakeBroker {
	calls = append(calls, "activebroker")
	if brokerOn {
		return &fakeBroker{}
	}
	return nil
}

func fakefd_InstallWindowsFileBroker(*fakeBroker) {
	calls = append(calls, "installbroker")
}

func fakefd_RegisterThreadBinder(f func() error) {
	calls = append(calls, fmt.Sprintf("registerbinder(%t)", f != nil))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	outcomes := []string{"ok", "down", "hinted"}
	for _, g := range []string{"linux", "windows", "darwin", "android", "freebsd"} {
		for _, req := range []PlatformType{PlatformAuto, PlatformWHPX, PlatformHVF, PlatformSystrap, PlatformKVM, "bogus"} {
			for _, oc := range outcomes {
				for _, lockdown := range []bool{false, true} {
					for _, allow := range []bool{false, true} {
						shadowGOOS = g
						hwOutcome, stubOutcome, kvmOutcome = oc, oc, oc
						calls = nil
						op, err := openPlatform(req, lockdown, allow)
						fmt.Fprintf(w, "open %s %s %s %t %t calls=%s name=%q fb=%q err=%q unavail=%t invalid=%t\n",
							g, req, oc, lockdown, allow, strings.Join(calls, ","), op.name, errText(op.fallbackFrom), errText(err),
							errors.Is(err, ErrPlatformUnavailable), errors.Is(err, ErrInvalidConfig))
					}
				}
			}
		}
	}
	for _, g := range []string{"windows", "darwin", "linux", "freebsd"} {
		for _, hw := range outcomes {
			for _, stub := range outcomes {
				for _, kvm := range []bool{false, true} {
					shadowGOOS = g
					hwOutcome, stubOutcome, kvmAvail = hw, stub, kvm
					calls = nil
					info := SystemInfo{AvailableBackends: []string{}}
					probeExecutionBackends(&info)
					var keys []string
					for k := range info.BackendDetails {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					var det []string
					for _, k := range keys {
						det = append(det, fmt.Sprintf("%s=%q", k, info.BackendDetails[k]))
					}
					var warn []string
					for _, s := range info.BackendWarnings {
						warn = append(warn, fmt.Sprintf("%q", s))
					}
					fmt.Fprintf(w, "probe %s %s %s %t calls=%s default=%q avail=%s warn=%s details=%s nildetails=%t\n",
						g, hw, stub, kvm, strings.Join(calls, ","), info.DefaultBackend, strings.Join(info.AvailableBackends, ","),
						strings.Join(warn, ","), strings.Join(det, ";"), info.BackendDetails == nil)
				}
			}
		}
	}
	for _, on := range []bool{false, true} {
		brokerOn = on
		calls = nil
		installHostLockdownBridges()
		fmt.Fprintf(w, "bridge %t calls=%s\n", on, strings.Join(calls, ","))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
