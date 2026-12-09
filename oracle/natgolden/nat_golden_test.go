package natgolden

// Golden data for the host NAT table of runsc --reproduce-nat and
// --reproduce-nftables (writeNATBlob, checkNftables) and the RDMA netdev
// scan (rdmaNetdevs) of runsc/sandbox. Each scenario runs on a locked thread
// in a fresh network namespace, installs fixed iptables rules, and records
// the blob that the real Go code passes to the sandbox.
// tests/Gvx.Tests/SandboxNatGoldenTests.cs replays the scenarios.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	_ "unsafe"

	"golang.org/x/sys/unix"
	_ "z.gfire.dev/gvx/runsc/sandbox"
)

//go:linkname writeNATBlob z.gfire.dev/gvx/runsc/sandbox.writeNATBlob
func writeNATBlob() (*os.File, error)

//go:linkname checkNftables z.gfire.dev/gvx/runsc/sandbox.checkNftables
func checkNftables() (*os.File, error)

//go:linkname rdmaNetdevs z.gfire.dev/gvx/runsc/sandbox.rdmaNetdevs
func rdmaNetdevs() (map[string]bool, error)

// natScenarios are the scenarios: the commands that set up the namespace,
// then the function to record ("legacy" for writeNATBlob, "nftables" for
// checkNftables). Keep tests/Gvx.Tests/SandboxNatGoldenTests.cs identical.
var natScenarios = []struct {
	name  string
	setup []string
	fn    string
}{
	{"empty-legacy", nil, "legacy"},
	{"rules-legacy", []string{
		"iptables-legacy -t nat -A POSTROUTING -o lo -j MASQUERADE",
		"iptables-legacy -t nat -A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.2:8080",
		"iptables-legacy -t nat -N CUSTOM",
		"iptables-legacy -t nat -A OUTPUT -d 192.0.2.0/24 -j CUSTOM",
		"iptables-legacy -t nat -A CUSTOM -p udp -j REDIRECT --to-ports 5353",
	}, "legacy"},
	{"empty-nftables", nil, "nftables"},
	{"rules-nftables", []string{
		"iptables-nft -t nat -A POSTROUTING -s 10.1.0.0/16 -j MASQUERADE",
		"iptables-nft -t nat -A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.3:8443",
	}, "nftables"},
	{"legacy-wins", []string{
		"iptables-legacy -t nat -A POSTROUTING -o lo -j MASQUERADE",
		"iptables-nft -t nat -A POSTROUTING -s 10.1.0.0/16 -j MASQUERADE",
	}, "nftables"},
}

func TestGoldenNAT(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_NATBLOB")
	if dir == "" {
		t.Skip("GVX_GOLDEN_NATBLOB is not set")
	}
	var b strings.Builder
	for _, sc := range natScenarios {
		fmt.Fprintf(&b, "scenario %s\n", sc.name)
		res := make(chan string)
		go func() {
			// The thread leaves the session's namespace for good. A goroutine
			// that exits locked takes its thread with it.
			runtime.LockOSThread()
			res <- runNATScenario(sc.setup, sc.fn)
		}()
		b.WriteString(<-res)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "scenarios.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	w.WriteString(b.String())
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func runNATScenario(setup []string, fn string) string {
	var b strings.Builder
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return fmt.Sprintf("unshare: %v\n", err)
	}
	for _, c := range setup {
		f := strings.Fields(c)
		if out, err := exec.Command(f[0], f[1:]...).CombinedOutput(); err != nil {
			fmt.Fprintf(&b, "setup %q: %v %s\n", c, err, out)
		}
	}
	var f *os.File
	var err error
	if fn == "legacy" {
		f, err = writeNATBlob()
	} else {
		f, err = checkNftables()
	}
	switch {
	case err != nil:
		fmt.Fprintf(&b, "err %v\n", err)
	case f == nil:
		b.WriteString("blob nil\n")
	default:
		data, rerr := io.ReadAll(f)
		f.Close()
		if rerr != nil {
			fmt.Fprintf(&b, "read %v\n", rerr)
		}
		fmt.Fprintf(&b, "blob %d %s\n", len(data), hex.EncodeToString(data))
	}
	// The legacy table after the call: checkNftables restores it.
	out, lerr := exec.Command("iptables-legacy", "-t", "nat", "-S").Output()
	fmt.Fprintf(&b, "after %v %q\n", lerr, out)
	devs, rerr := rdmaNetdevs()
	names := make([]string, 0, len(devs))
	for n := range devs {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintf(&b, "rdma nil=%t %v err=%v\n", devs == nil, names, rerr)
	return b.String()
}
