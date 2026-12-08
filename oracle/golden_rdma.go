package main

// Golden data for pkg/rdma. tests/Gvx.Tests/RdmaGoldenTests.cs replays it.
//
// collect.txt holds scenarios. Each builds a fake sysfs tree from a healthy
// topology with random mutations, prints it, runs rdma.Collect, and prints
// the JSON of the snapshot or the error, with the tree root shown as $ROOT:
//
//	scenario <n>
//	uverbs <name>:<major>:<minor> ...     (or "uverbs -")
//	d <%q path>                           directory
//	f <%q path> <hex content or ->        file
//	l <%q path> <%q target>               symlink
//	result ok <json> | ok null | err <message>
//	end
//
// load.txt lists rdma.Load results for given file contents:
//
//	load <%q content> => ok <json> | nil | err <message>

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/rdma"
)

func init() { registerGolden("rdma", goldenRdma) }

func goldenRdma(dir string) error {
	tmp, err := os.MkdirTemp("", "rdma_golden_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(0x72646d61, 4))
	var ferr error
	if err := createText(filepath.Join(dir, "collect.txt"), func(w *bufio.Writer) {
		for i := 0; i < 70 && ferr == nil; i++ {
			ferr = rdmaScenario(w, r, filepath.Join(tmp, fmt.Sprintf("s%d", i)), i)
		}
	}); err != nil {
		return err
	}
	if ferr != nil {
		return ferr
	}
	return createText(filepath.Join(dir, "load.txt"), func(w *bufio.Writer) { rdmaLoad(w, tmp) })
}

// rdmaEntry is one node of a fake sysfs tree.
type rdmaEntry struct {
	kind    byte // 'd', 'f', or 'l'
	content string
}

type rdmaTree map[string]*rdmaEntry

func (t rdmaTree) dir(p string) {
	for q := p; q != "." && q != "/" && q != ""; q = filepath.Dir(q) {
		if _, ok := t[q]; !ok {
			t[q] = &rdmaEntry{kind: 'd'}
		}
	}
}

func (t rdmaTree) file(p, content string) {
	t.dir(filepath.Dir(p))
	t[p] = &rdmaEntry{kind: 'f', content: content}
}

func (t rdmaTree) link(p, target string) {
	t.dir(filepath.Dir(p))
	t[p] = &rdmaEntry{kind: 'l', content: target}
}

// remove deletes p and everything under it.
func (t rdmaTree) remove(p string) {
	for k := range t {
		if k == p || strings.HasPrefix(k, p+"/") {
			delete(t, k)
		}
	}
}

func (t rdmaTree) sorted() []string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	// Parents sort before children.
	sort.Strings(keys)
	return keys
}

func (t rdmaTree) write(root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	for _, k := range t.sorted() {
		e := t[k]
		p := filepath.Join(root, k)
		var err error
		switch e.kind {
		case 'd':
			err = os.MkdirAll(p, 0o755)
		case 'f':
			err = os.WriteFile(p, []byte(e.content), 0o644)
		case 'l':
			err = os.Symlink(e.content, p)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func rdmaBase(r *rand.Rand, t rdmaTree, ndev int) (specs []rdma.UverbsSpec, leaves []string) {
	t.file("class/infiniband_verbs/abi_version", "1\n")
	drivers := []string{"mlx5_core", "irdma", "ice", "idpf", "i40e", "efa", "bnxt_en"}
	for i := 0; i < ndev; i++ {
		root := fmt.Sprintf("pci0000:%02x", 7+i/2)
		bridge := fmt.Sprintf("0000:%02x:01.0", 7+i/2)
		bus := 0x0c + i
		fn := r.IntN(2)
		leaf := fmt.Sprintf("devices/%s/%s/0000:%02x:00.%d", root, bridge, bus, fn)
		leaves = append(leaves, leaf)
		drv := drivers[r.IntN(len(drivers))]
		t.file(leaf+"/class", "0x020000\n")
		t.file(leaf+"/vendor", "0x15b3\n")
		t.file(leaf+"/device", "0x101d\n")
		t.file(leaf+"/numa_node", fmt.Sprintf("%d\n", i%2))
		t.file(leaf+"/uevent", fmt.Sprintf("DRIVER=%s\nPCI_CLASS=20000\nPCI_SLOT_NAME=%s\n", drv, filepath.Base(leaf)))
		t.file(leaf+"/config", string(patternBytes(64, uint64(i+1))))
		if fn == 1 {
			// Function 0 of the same slot, which NCCL reads in its place.
			f0 := leaf[:len(leaf)-1] + "0"
			t.file(f0+"/class", "0x020000\n")
			t.file(f0+"/uevent", "DRIVER="+drv+"\n")
		}
		t.file(fmt.Sprintf("devices/%s/%s/class", root, bridge), "0x060400\n")
		t.file(fmt.Sprintf("devices/%s/%s/uevent", root, bridge), "DRIVER=pcieport\n")
		t.file(fmt.Sprintf("devices/%s/%s/config", root, bridge), string(patternBytes(256, 99)))
		t.dir("devices/" + root)

		uv := fmt.Sprintf("uverbs%d", i)
		ib := fmt.Sprintf("mlx5_%d", i)
		minor := int64(192 + i)
		t.file("class/infiniband_verbs/"+uv+"/dev", fmt.Sprintf("231:%d\n", minor))
		t.file("class/infiniband_verbs/"+uv+"/ibdev", ib+"\n")
		t.file("class/infiniband_verbs/"+uv+"/abi_version", "1\n")
		ibDir := "class/infiniband/" + ib
		t.link(ibDir+"/device", "../../../"+leaf)
		t.file(ibDir+"/node_type", "1: CA\n")
		t.file(ibDir+"/node_guid", fmt.Sprintf("b8ce:f603:00%02x:1234\n", i))
		t.file(ibDir+"/fw_ver", "28.39.1002\n")
		t.file(ibDir+"/node_desc", "host <x> & \"y\"\n")
		for port := 1; port <= 1+r.IntN(2); port++ {
			pd := fmt.Sprintf("%s/ports/%d", ibDir, port)
			t.file(pd+"/link_layer", "Ethernet\n")
			t.file(pd+"/cap_mask", "0x00010000\n")
			t.file(pd+"/state", "4: ACTIVE\n")
			for g := 0; g < 2+r.IntN(4); g++ {
				t.file(fmt.Sprintf("%s/gids/%d", pd, g), "fe80:0000:0000:0000:0000:0000:0000:0001\n")
			}
			t.file(pd+"/pkeys/0", "0xffff\n")
			t.file(pd+"/counters/port_xmit_data", "0\n")
			t.file(pd+"/hw_counters/rx_write_requests", "0\n")
		}
		nd := fmt.Sprintf("eth%d", i)
		t.dir(leaf + "/net/" + nd)
		t.link("class/net/"+nd, "../../"+leaf+"/net/"+nd)
		t.file(leaf+"/net/"+nd+"/address", fmt.Sprintf("b8:ce:f6:03:00:%02x\n", i))
		t.file(leaf+"/net/"+nd+"/mtu", "1500\n")
		t.file(leaf+"/net/"+nd+"/operstate", "up\n")
		t.file(leaf+"/net/"+nd+"/ifindex", fmt.Sprintf("%d\n", 3+i))
		specs = append(specs, rdma.UverbsSpec{Name: uv, Major: 231, Minor: minor})
		t.link("bus/pci/devices/"+filepath.Base(leaf), "../../../"+leaf)
	}
	// A GPU and an unrelated NVMe device on another root.
	gpu := "devices/pci0000:80/0000:80:00.0/0000:81:00.0"
	t.file(gpu+"/class", "0x030200\n")
	t.file(gpu+"/uevent", "DRIVER=nvidia\n")
	t.file("devices/pci0000:80/0000:80:00.0/class", "0x060400\n")
	t.link("bus/pci/devices/0000:81:00.0", "../../../"+gpu)
	nvme := "devices/pci0000:80/0000:80:02.0"
	t.file(nvme+"/class", "0x010802\n")
	t.link("bus/pci/devices/0000:80:02.0", "../../../"+nvme)
	for _, n := range []string{"online", "possible", "has_cpu", "has_memory"} {
		t.file("devices/system/node/"+n, "0-1\n")
	}
	return specs, leaves
}

// rdmaMutations each break or vary one part of the tree.
var rdmaMutations = []func(r *rand.Rand, t rdmaTree, specs []rdma.UverbsSpec, leaves []string) []rdma.UverbsSpec{
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband_verbs/abi_version")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		s[0].Minor++
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.file("class/infiniband_verbs/"+s[0].Name+"/ibdev", "../evil\n")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.link("class/infiniband/mlx5_0/device", "/")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.link("class/infiniband/mlx5_0/device", "../../../devices/pci0000:07/gone")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.dir("devices/platform/foo")
		t.link("class/infiniband/mlx5_0/device", "../../../devices/platform/foo")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.dir("devices/pci0000:07/0000:07:01.0/weird")
		t.link("class/infiniband/mlx5_0/device", "../../../devices/pci0000:07/0000:07:01.0/weird")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband/mlx5_0/ports/1/gids")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband/mlx5_0/ports/1/pkeys")
		t.remove("class/infiniband/mlx5_0/ports/1/hw_counters")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband/mlx5_0/ports/1/gids")
		t.dir("class/infiniband/mlx5_0/ports/1/gids/.hidden")
		t.file("class/infiniband/mlx5_0/ports/1/gids/a b", "x\n")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband/mlx5_0/ports")
		t.dir("class/infiniband/mlx5_0/ports/.x")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband/mlx5_0/ports")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove(l[0] + "/net")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.dir(l[0] + "/net/-bad")
		t.dir(l[0] + "/net/eth9")
		t.file("class/net/eth9/speed", "100000\n")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.file(l[0]+"/uevent", "PCI_CLASS=20000\n")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove(l[0] + "/uevent")
		t.dir(l[0] + "/uevent")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove(l[0] + "/config")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove(l[0] + "/config")
		t.dir(l[0] + "/config")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("bus")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("devices/pci0000:80/0000:80:00.0/0000:81:00.0/class")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("devices/system")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("devices/system")
		t.file("devices/system/node", "x")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		s[0].Name = "uverbs/0"
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		return nil
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.link("class/infiniband/mlx5_0/device", "device")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.remove("class/infiniband_verbs/" + s[0].Name + "/abi_version")
		return s
	},
	func(r *rand.Rand, t rdmaTree, s []rdma.UverbsSpec, l []string) []rdma.UverbsSpec {
		t.file("class/infiniband/mlx5_0/hca_type", "MT4123\n")
		t.file("class/infiniband/mlx5_0/board_id", "")
		return s
	},
}

func rdmaScenario(w *bufio.Writer, r *rand.Rand, root string, n int) error {
	t := rdmaTree{}
	specs, leaves := rdmaBase(r, t, 1+r.IntN(3))
	if n > 0 {
		for k := r.IntN(3); k > 0 && len(specs) > 0; k-- {
			specs = rdmaMutations[r.IntN(len(rdmaMutations))](r, t, specs, leaves)
		}
	}
	if n < len(rdmaMutations) && n > 0 && len(specs) > 0 {
		// Cover every mutation at least once.
		specs = rdmaMutations[n](r, t, specs, leaves)
	}
	fmt.Fprintf(w, "scenario %d\n", n)
	if len(specs) == 0 {
		fmt.Fprintf(w, "uverbs -\n")
	} else {
		parts := make([]string, len(specs))
		for i, s := range specs {
			parts[i] = fmt.Sprintf("%s:%d:%d", s.Name, s.Major, s.Minor)
		}
		fmt.Fprintf(w, "uverbs %s\n", strings.Join(parts, " "))
	}
	for _, k := range t.sorted() {
		e := t[k]
		switch e.kind {
		case 'd':
			fmt.Fprintf(w, "d %q\n", k)
		case 'f':
			fmt.Fprintf(w, "f %q %s\n", k, tcpHex([]byte(e.content)))
		case 'l':
			fmt.Fprintf(w, "l %q %q\n", k, e.content)
		}
	}
	if err := t.write(root); err != nil {
		return err
	}
	s, err := rdma.Collect(root, specs)
	switch {
	case err != nil:
		fmt.Fprintf(w, "result err %s\n", strings.ReplaceAll(err.Error(), root, "$ROOT"))
	case s == nil:
		fmt.Fprintf(w, "result ok null\n")
	default:
		b, err := json.Marshal(s)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "result ok %s\n", b)
		// Save writes the same JSON.
		dst := filepath.Join(root, "out", "snap.json")
		if err := s.Save(dst); err != nil {
			return err
		}
		saved, err := os.ReadFile(dst)
		if err != nil {
			return err
		}
		if string(saved) != string(b) {
			return fmt.Errorf("rdma golden: Save differs from json.Marshal")
		}
	}
	fmt.Fprintf(w, "end\n")
	return nil
}

func rdmaLoad(w *bufio.Writer, tmp string) {
	inputs := []string{
		"", "{", "null", "{}", "[1,", `{"verbs_abi_version":"1\n"}`, `{"VERBS_ABI_VERSION":"2","Devices":null}`,
		`{"pci_nodes":[{"path":"devices/pci0000:07","attrs":{"b":"2","a":"1"},"config":"AAEC"}]}`,
		`{"devices":[{"uverbs":"uverbs0","driver_id":17,"ports":{"1":{"gid_names":["0","1"],"pkey_names":null}},"netdevs":[{"name":"eth0","attrs":{},"err_attrs":{"speed":22}}]}],"numa":{"aggregate":{"online":"0\n"}}}`,
		`{"numa":null,"unknown":[1,2,{"x":true}]}`, `{"verbs_abi_version":"<&\ud800"}`,
		"{\"a\":1}x", `{"devices":[{"ports":{"1":{}}}]}`,
	}
	for i, in := range inputs {
		p := filepath.Join(tmp, fmt.Sprintf("load%d.json", i))
		if err := os.WriteFile(p, []byte(in), 0o644); err != nil {
			panic(err)
		}
		s, err := rdma.Load(p)
		switch {
		case err != nil:
			fmt.Fprintf(w, "load %q => err %s\n", in, strings.ReplaceAll(err.Error(), tmp, "$ROOT"))
		case s == nil:
			fmt.Fprintf(w, "load %q => nil\n", in)
		default:
			b, err := json.Marshal(s)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "load %q => ok %s\n", in, b)
		}
	}
	s, err := rdma.Load(filepath.Join(tmp, "missing.json"))
	fmt.Fprintf(w, "missing => %t %v\n", s == nil, err)
}
