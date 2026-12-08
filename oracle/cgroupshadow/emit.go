//go:build ignore

// This file is not part of the oracle build. oracle/golden_cgroup.go copies
// it next to the sources of .references/runsc/cgroup into a temporary main
// package, so it reaches the unexported helpers and can point the cgroup root
// at a fixture tree. It never touches the host's cgroups.
//
// Each line is a JSON object. File system scenarios list the fixture they
// start from ("setup"), the call, its result, and the tree afterwards; the
// fixture root prints as $ROOT.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	sddbus "github.com/coreos/go-systemd/v22/dbus"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
)

var (
	out  *bufio.Writer
	root string
)

func line(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	out.Write(b)
	out.WriteByte('\n')
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), root, "$ROOT")
}

type fnLine struct {
	Op   string   `json:"op"`
	Args []string `json:"args,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
	// Errs lists every error Go gives over repeated calls, when the error
	// depends on map iteration order.
	Errs []string `json:"errs,omitempty"`
}

// errSet calls fn many times and returns its distinct errors, sorted, when
// there is more than one.
func errSet(fn func() error) []string {
	seen := map[string]bool{}
	for i := 0; i < 300; i++ {
		seen[errStr(fn())] = true
	}
	if len(seen) < 2 {
		return nil
	}
	var out []string
	for e := range seen {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// pinErr returns errs[0] when Go's map order makes the error vary, so the
// recorded err does not depend on the run. The replay accepts any of errs.
func pinErr(err string, errs []string) string {
	if len(errs) > 0 {
		return errs[0]
	}
	return err
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	out = bufio.NewWriter(f)
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	root, err = os.MkdirTemp("", "gvx-cgroup-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)
	// Point the cgroup root at the fixture, as cgroupRoot() would find it.
	cgroupRootInternal = cgroupRootInfo{path: root}
	cgroupRootOnce.Do(func() {})

	emitParse()
	emitJSON()
	emitFS()

	if err := out.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}

func emitParse() {
	mountinfos := []string{
		"",
		"36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n",
		"30 23 0:26 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:4 - tmpfs tmpfs ro,mode=755\n31 30 0:27 / /sys/fs/cgroup/unified rw,nosuid shared:5 - cgroup2 cgroup2 rw,nsdelegate\n",
		"31 30 0:27 / /sys/fs/cgroup rw,nosuid shared:5 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n",
		"31 30 0:27 / /sys/fs/cgroup rw,nosuid shared:5 - cgroup2 cgroup2 rw\n",
		"32 30 0:28 / /sys/fs/cgroup/cpu,cpuacct rw,nosuid shared:6 - cgroup cgroup rw,cpu,cpuacct\n",
		"32 30 0:28 / /sys/fs/cgroup/memory rw shared:6 - cgroup cgroup rw,memory\n",
		"32 30 0:28 / /sys/fs/cgroup/systemd rw shared:6 - cgroup cgroup rw,xattr,name=systemd\n",
		"32 30 0:28 / /custom/name=systemd rw shared:6 - cgroup cgroup rw,name=systemd\n",
		"32 30 0:28 / /custom/mycg rw shared:6 - cgroup cgroup rw,mycg\n",
		"short line\n32 30 0:28 / /a/b rw - cgroup2 cgroup2 nsdelegate,rw\r\n",
		"32 30 0:28 / /a/b rw opt:1 opt:2 - cgroup2 cgroup2 rw\n",
	}
	for _, m := range mountinfos {
		info := parseCgroupRoot(strings.NewReader(m))
		line(fnLine{Op: "parseCgroupRoot", Args: []string{m}, Out: fmt.Sprintf("%s %t", info.path, info.nsdelegate)})
	}

	procCgroups := []string{
		"",
		"0::/user.slice/user-1000.slice/session-1.scope\n",
		"12:cpu,cpuacct:/a/b\n11:memory:/c\n10:name=systemd:/d\n9:pids:/e\n8:net_cls,net_prio:/f\n7:rdma:/g\n6:unknownctl:/h\n0::/i\n",
		"bad line\n",
		"1:cpu:/x:y\n",
		"2:memory:/sub/m\n3:cpuset:/other\n",
	}
	mounts := []string{
		"",
		"31 30 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
		"31 30 0:27 /user.slice /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n32 30 0:28 /other /x rw - cgroup2 cgroup2 rw\n",
		"32 30 0:28 /sub /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n33 30 0:29 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu,cpuacct\n34 30 0:30 /x /sys/fs/cgroup/systemd rw - cgroup cgroup rw,name=systemd\n",
		"32 30 0:28 rel /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n",
		"31 30 0:27 rel /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
	}
	for _, pc := range procCgroups {
		for _, mi := range mounts {
			for _, unified := range []bool{false, true} {
				paths, err := loadPathsHelper(strings.NewReader(pc), strings.NewReader(mi), unified)
				line(fnLine{Op: "loadPathsHelper", Args: []string{pc, mi, strconv.FormatBool(unified)}, Out: sortedMap(paths), Err: errStr(err)})
			}
		}
	}
	for _, s := range []string{"0", "0-3", "0-3,5", "1,2,3", "3-1", "-1", "a", "1-2-3", "", "0-", "0,,1", " 1", "5-5"} {
		n, err := countCpuset(s)
		line(fnLine{Op: "countCpuset", Args: []string{s}, Out: strconv.Itoa(n), Err: errStr(err)})
	}
	for _, s := range []string{"max 100000", "50000 100000\n", "  max 1 ", "100", "x 100", "100 x", "0 100", "100 0", "-5 100", "max -1", "1 2 3", "max  100", "9223372036854775808 1"} {
		q, p, err := ParseCPUMax(s)
		line(fnLine{Op: "ParseCPUMax", Args: []string{s}, Out: fmt.Sprintf("%d %d", q, p), Err: errStr(err)})
	}
	for _, s := range []string{"0", "0-7", "1,3,5", "0-3,8-11", "1,,2,", " 2 , 4 ", "", ",", "5-2", "x", "1-x", "x-1", "63-65", "4294967296", "0-0"} {
		b, err := RangeToBits(s)
		line(fnLine{Op: "RangeToBits", Args: []string{s}, Out: fmt.Sprintf("%x", b), Err: errStr(err)})
	}
	for _, v := range []uint64{0, 1, 2, 3, 1024, 262144, 262145, 1 << 40} {
		line(fnLine{Op: "convertCPUShares", Args: []string{strconv.FormatUint(v, 10)}, Out: strconv.FormatUint(convertCPUSharesToCgroupV2Value(v), 10)})
	}
	for _, v := range [][2]int64{{0, -1}, {-1, 100}, {0, 100}, {200, 0}, {200, -1}, {200, -5}, {50, 100}, {300, 100}, {100, 100}} {
		r, err := convertMemorySwapToCgroupV2Value(v[0], v[1])
		line(fnLine{Op: "convertMemorySwap", Args: []string{strconv.FormatInt(v[0], 10), strconv.FormatInt(v[1], 10)}, Out: strconv.FormatInt(r, 10), Err: errStr(err)})
	}
	for _, v := range []uint16{0, 10, 100, 500, 1000, 1, 65535} {
		line(fnLine{Op: "convertBlkIO", Args: []string{strconv.Itoa(int(v))}, Out: strconv.FormatUint(convertBlkIOToIOWeightValue(v), 10)})
	}
	for _, v := range []int64{0, -1, 1, -2, 9223372036854775807} {
		line(fnLine{Op: "numToStr", Args: []string{strconv.FormatInt(v, 10)}, Out: numToStr(v)})
	}
	for _, s := range []string{"usage_usec 100", "a b c", "single", "k -5", "k x", "k 18446744073709551616", "k -18446744073709551616", "k 0x10", " k 1"} {
		k, v, err := parseKeyValue(s)
		line(fnLine{Op: "parseKeyValue", Args: []string{s}, Out: fmt.Sprintf("%q %d", k, v), Err: errStr(err)})
	}
	for _, p := range []string{"", "a:b:c", "a:b", "a:b:c:d", "/abs/path", "::"} {
		line(fnLine{Op: "LikelySystemdPath", Args: []string{p}, Out: strconv.FormatBool(LikelySystemdPath(p))})
		for _, rootless := range []bool{false, true} {
			r, err := TransformSystemdPath(p, "cid", rootless)
			line(fnLine{Op: "TransformSystemdPath", Args: []string{p, strconv.FormatBool(rootless)}, Out: r, Err: errStr(err)})
		}
	}
	for _, s := range []string{"system.slice", "-.slice", "test-a-b.slice", "a", "a-", "-", "test.slice.slice", "a--b.slice", ".slice", "a/b.slice", "a-.slice", "-a.slice", "user-1000.slice"} {
		line(fnLine{Op: "expandSlice", Args: []string{s}, Out: expandSlice(s), Err: errStr(validSlice(s))})
	}
	rules := [][]DeviceRule{
		nil,
		{{Type: "c", Major: 1, Minor: 3, Access: "rwm"}},
		{{Type: "c", Major: DeviceAny, Minor: DeviceAny, Access: "m"}, {Type: "b", Major: 8, Minor: DeviceAny, Access: "rw"}},
		{{Type: "b", Major: DeviceAny, Minor: 7, Access: "r"}, {Type: "c", Major: 10, Minor: 200, Access: "mrw"}},
		{{Type: "x", Major: 1, Minor: 1, Access: "r"}},
		{{Type: "c", Major: 1, Minor: 1, Access: "q"}},
		{{Type: "c", Major: 1, Minor: 1, Access: ""}},
		{{Type: "c", Major: 2147483648, Minor: 1, Access: "r"}},
		{{Type: "c", Major: 1, Minor: 2147483648, Access: "r"}},
		{{Type: "c", Major: -5, Minor: -7, Access: "w"}},
	}
	for _, rs := range rules {
		var strs []string
		for _, r := range rs {
			strs = append(strs, r.String())
		}
		insns, err := deviceFilter(rs)
		var is []string
		for _, i := range insns {
			is = append(is, fmt.Sprintf("%d,%d,%d,%d", i.Op, i.Reg, i.Off, i.Imm))
		}
		line(fnLine{Op: "deviceFilter", Args: []string{jsonOf(rs)}, Out: strings.Join(strs, "|") + " " + strings.Join(is, " "), Err: errStr(err)})
	}
	a := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rwm"}, {Type: "b", Major: 8, Minor: 0, Access: "r"}}
	b := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rwm"}, {Type: "c", Major: 1, Minor: 3, Access: "rw"}, {Type: "b", Major: 8, Minor: 0, Access: "r"}, {Type: "c", Major: 5, Minor: 1, Access: "m"}}
	line(fnLine{Op: "missingDeviceRules", Out: jsonOf(missingDeviceRules(a, b)) + " " + jsonOf(missingDeviceRules(nil, a)) + " " + jsonOf(missingDeviceRules(a, nil))})
	st := deviceState{Rules: a, Filter: 42}
	line(fnLine{Op: "deviceState", Out: jsonOf(st) + " " + jsonOf(deviceState{})})

	resources := []string{
		`null`,
		`{}`,
		`{"cpu":{"shares":1024,"quota":50000,"period":100000}}`,
		`{"cpu":{"shares":0,"quota":-1}}`,
		`{"cpu":{"quota":12345}}`,
		`{"cpu":{"period":0,"quota":0}}`,
		`{"cpu":{"period":250000}}`,
		`{"cpu":{"cpus":"0-3","mems":"0"}}`,
		`{"cpu":{"cpus":"x"}}`,
		`{"cpu":{"mems":"3-1"}}`,
		`{"memory":{"limit":1000,"swap":2000,"reservation":500}}`,
		`{"memory":{"swap":2000}}`,
		`{"memory":{"limit":1000,"swap":500}}`,
		`{"memory":{"limit":-1,"swap":0}}`,
		`{"pids":{"limit":-1}}`,
		`{"pids":{"limit":0}}`,
		`{"hugepageLimits":[{"pageSize":"2MB","limit":1}]}`,
		`{"blockIO":{"weight":100}}`,
	}
	for _, r := range resources {
		var res *specs.LinuxResources
		json.Unmarshal([]byte(r), &res)
		names := make([]string, 0, len(controllers2))
		for n := range controllers2 {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			props, err := controllers2[n].generateProperties(res)
			line(fnLine{Op: "generateProperties", Args: []string{n, r}, Out: propsString(props), Err: errStr(err)})
		}
		for _, ctrls := range [][]string{nil, {"cpu", "cpuset", "io", "memory", "pids"}, {"cpu", "cpuset", "io", "memory", "pids", "hugetlb"}, {"memory"}} {
			cg := &cgroupSystemd{cgroupV2: cgroupV2{Controllers: ctrls, Path: "/p"}}
			props, err := cg.resourceProps(res)
			out := ""
			if err == nil {
				out = strconv.Itoa(len(props))
			}
			errs := errSet(func() error { _, e := cg.resourceProps(res); return e })
			line(fnLine{Op: "resourceProps", Args: []string{strings.Join(ctrls, ","), r}, Out: out, Err: pinErr(errStr(err), errs), Errs: errs})
		}
	}
	mock := CreateMockSystemdCgroup().(*cgroupSystemd)
	line(fnLine{Op: "mockSystemd", Out: mock.unitName() + " " + mock.MakePath("cpu") + " " + mock.cgroupV2.MakePath("") + " " + strconv.FormatBool(OwnsCPULimit(mock))})
	for _, p := range []string{"system.slice:runsc:abc", "user-1000.slice:pfx:n", "-.slice:p:n"} {
		parts := strings.Split(p, ":")
		cg := &cgroupSystemd{Parent: parts[0], ScopePrefix: parts[1], Name: parts[2], cgroupV2: cgroupV2{Mountpoint: "/sys/fs/cgroup"}}
		cg.Path = filepath.Join(expandSlice(cg.Parent), cg.unitName())
		line(fnLine{Op: "systemdPaths", Args: []string{p}, Out: cg.unitName() + " " + cg.MakePath("") + " " + cg.Path})
	}
	for _, isV2 := range []bool{false, true} {
		for _, parents := range []map[string]string{{}, {"cgroup2": "/a/b", "cpu": "/c"}} {
			cg, err := newSelf(parents, isV2, "/sys/fs/cgroup")
			out := ""
			if err == nil {
				j := &CgroupJSON{Cgroup: cg}
				b, _ := j.MarshalJSON()
				out = string(b) + " " + strconv.FormatBool(OwnsCPULimit(cg))
			}
			line(fnLine{Op: "newSelf", Args: []string{strconv.FormatBool(isV2), sortedMap(parents)}, Out: out, Err: errStr(err)})
		}
	}
	v1 := &cgroupV1{Name: "/n", Parents: map[string]string{"cpu": "/p", "memory": "rel"}, Own: map[string]bool{"cpu": true}}
	var mps []string
	for _, c := range []string{"cpu", "memory", "pids", ""} {
		mps = append(mps, strings.ReplaceAll(v1.MakePath(c), root, "$ROOT"))
	}
	line(fnLine{Op: "v1MakePath", Out: strings.Join(mps, " ") + " " + strconv.FormatBool(OwnsCPULimit(v1))})
	v2 := &cgroupV2{Mountpoint: "/sys/fs/cgroup", Path: "/a/b", Own: []string{"/sys/fs/cgroup/a/b"}}
	line(fnLine{Op: "v2MakePath", Out: v2.MakePath("x") + " " + strconv.FormatBool(OwnsCPULimit(v2)) + " " + strconv.FormatBool(OwnsCPULimit(&cgroupV2{Mountpoint: "/m", Path: "p"}))})
	_, cerr := (&cgroupV1{}).CloneIntoCgroup()
	_, serr := mock.CloneIntoCgroup()
	line(fnLine{Op: "CloneIntoCgroup", Out: errStr(cerr) + "|" + errStr(serr)})
}

func propsString(props []sddbus.Property) string {
	var s []string
	for _, p := range props {
		s = append(s, fmt.Sprintf("%s=%T:%v", p.Name, p.Value.Value(), p.Value.Value()))
	}
	if props == nil {
		return "nil"
	}
	return "[" + strings.Join(s, " ") + "]"
}

func sortedMap(m map[string]string) string {
	if m == nil {
		return "nil"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var s []string
	for _, k := range keys {
		s = append(s, k+"="+m[k])
	}
	return strings.Join(s, " ")
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func emitJSON() {
	inputs := []string{
		`{"cgroupv1":{"name":"/n","parents":{"b":"2","a":"1"},"own":{"cpu":true,"memory":false}}}`,
		`{"cgroupv2":{"mountpoint":"/sys/fs/cgroup","path":"/a","controllers":["cpu","io"],"own":["/sys/fs/cgroup/a"]}}`,
		`{"cgroupsystemd":{"mountpoint":"/m","path":"/p","controllers":null,"own":null,"Name":"n","Parent":"system.slice","ScopePrefix":"runsc"}}`,
		`{"cgroupv1":{},"cgroupv2":{}}`,
		`{"cgroupunknown":null}`,
		`{}`,
		`null`,
		`[1]`,
		`{"cgroupv1":{"name":5}}`,
		`{"cgroupv2":{"path":"x","extra":1}}`,
		`{"cgroupv1":`,
	}
	for _, in := range inputs {
		var j CgroupJSON
		err := json.Unmarshal([]byte(in), &j)
		o := ""
		if err == nil {
			b, _ := json.Marshal(&j)
			o = string(b)
		}
		line(fnLine{Op: "CgroupJSON", Args: []string{in}, Out: o, Err: errStr(err)})
	}
	j := &CgroupJSON{}
	b, _ := json.Marshal(j)
	line(fnLine{Op: "CgroupJSON.nil", Out: string(b)})
}

// fixture is a list of entries: {"d", path} or {"f", path, content}.
type fixture [][]string

func applyFixture(fx fixture) {
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		os.RemoveAll(filepath.Join(root, e.Name()))
	}
	for _, e := range fx {
		p := filepath.Join(root, e[1])
		switch e[0] {
		case "d":
			if err := os.MkdirAll(p, 0o755); err != nil {
				panic(err)
			}
		case "f":
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				panic(err)
			}
			if err := os.WriteFile(p, []byte(e[2]), 0o644); err != nil {
				panic(err)
			}
		}
	}
}

func dumpTree() [][]string {
	var t [][]string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			t = append(t, []string{"d", rel})
			return nil
		}
		b, _ := os.ReadFile(p)
		t = append(t, []string{"f", rel, string(b)})
		return nil
	})
	return t
}

type fsLine struct {
	Op    string     `json:"op"`
	Name  string     `json:"name"`
	Setup fixture    `json:"setup"`
	Call  string     `json:"call"`
	Arg   string     `json:"arg"`
	Res   string     `json:"res"`
	Out   string     `json:"out"`
	Err   string     `json:"err,omitempty"`
	Errs  []string   `json:"errs,omitempty"`
	Tree  [][]string `json:"tree"`
}

func parseRes(r string) *specs.LinuxResources {
	var res *specs.LinuxResources
	if err := json.Unmarshal([]byte(r), &res); err != nil {
		panic(err)
	}
	return res
}

// v1Files is the fixture of a v1 cgroup "/n" whose controllers exist, with
// the files the controllers write.
func v1Files(ctrls ...string) fixture {
	files := map[string][]string{
		"memory":   {"memory.limit_in_bytes", "memory.soft_limit_in_bytes", "memory.memsw.limit_in_bytes", "memory.kmem.limit_in_bytes", "memory.kmem.tcp.limit_in_bytes", "memory.swappiness", "memory.oom_control"},
		"cpu":      {"cpu.shares", "cpu.cfs_quota_us", "cpu.cfs_period_us", "cpu.rt_period_us", "cpu.rt_runtime_us"},
		"cpuset":   {"cpuset.cpus", "cpuset.mems"},
		"blkio":    {"blkio.weight", "blkio.leaf_weight", "blkio.weight_device", "blkio.leaf_weight_device", "blkio.throttle.read_bps_device", "blkio.throttle.write_bps_device", "blkio.throttle.read_iops_device", "blkio.throttle.write_iops_device"},
		"net_cls":  {"net_cls.classid"},
		"net_prio": {"net_prio.ifpriomap"},
		"pids":     {"pids.max"},
		"hugetlb":  {"hugetlb.2MB.limit_in_bytes", "hugetlb.1GB.limit_in_bytes"},
	}
	var fx fixture
	for _, c := range ctrls {
		fx = append(fx, []string{"d", c + "/n"})
		for _, f := range files[c] {
			fx = append(fx, []string{"f", c + "/n/" + f, "old"})
		}
	}
	return fx
}

func emitFS() {
	all := []string{"blkio", "cpu", "cpuset", "hugetlb", "memory", "net_cls", "net_prio", "pids"}
	fullRes := `{"memory":{"limit":1000,"reservation":500,"swap":2000,"kernel":7,"kernelTCP":8,"swappiness":60,"disableOOMKiller":true},"cpu":{"shares":512,"quota":20000,"period":100000,"realtimeRuntime":5,"realtimePeriod":6,"cpus":"0-1","mems":"0"},"blockIO":{"weight":300,"leafWeight":200,"weightDevice":[{"major":8,"minor":0,"weight":100,"leafWeight":50},{"major":8,"minor":16}],"throttleReadBpsDevice":[{"major":8,"minor":0,"rate":10}],"throttleWriteBpsDevice":[{"major":8,"minor":0,"rate":20}],"throttleReadIOPSDevice":[{"major":8,"minor":0,"rate":30}],"throttleWriteIOPSDevice":[{"major":8,"minor":0,"rate":40}]},"network":{"classID":17,"priorities":[{"name":"eth0","priority":1},{"name":"lo","priority":2}]},"pids":{"limit":99},"hugepageLimits":[{"pageSize":"2MB","limit":4194304}]}`
	own := func(ctrls ...string) string {
		m := map[string]bool{}
		for _, c := range ctrls {
			m[c] = true
		}
		return jsonOf(m)
	}
	type v1Case struct {
		name, call, arg, res string
		setup                fixture
	}
	cases := []v1Case{
		{"update-full", "v1.update", own(all...), fullRes, v1Files(all...)},
		{"update-empty", "v1.update", own(all...), `{}`, v1Files(all...)},
		{"update-nil", "v1.update", own(all...), `null`, v1Files(all...)},
		{"update-unified", "v1.update", own("cpu"), `{"unified":{"a":"b"}}`, v1Files("cpu")},
		{"update-missing-optional", "v1.update", own("cpu", "pids"), `{"pids":{"limit":5}}`, v1Files("cpu")},
		{"update-missing-optional-ok", "v1.update", own("cpu", "pids"), `{"cpu":{"shares":2}}`, v1Files("cpu")},
		{"update-missing-memory", "v1.update", own("memory"), `{}`, nil},
		{"update-not-owned", "v1.update", own(), fullRes, v1Files(all...)},
		{"update-cpuset-fill", "v1.update", own("cpuset"), `{"cpu":{"cpus":""}}`, fixture{{"f", "cpuset/cpuset.cpus", "0-7\n"}, {"f", "cpuset/cpuset.mems", "0"}, {"d", "cpuset/n"}, {"f", "cpuset/n/cpuset.cpus", ""}, {"f", "cpuset/n/cpuset.mems", "  \n"}}},
		{"update-cpuset-fill-nested", "v1.update", own("cpuset"), `null`, fixture{{"f", "cpuset/cpuset.cpus", "1"}, {"f", "cpuset/cpuset.mems", ""}, {"d", "cpuset/n"}, {"f", "cpuset/n/cpuset.cpus", ""}, {"f", "cpuset/n/cpuset.mems", "0"}}},
		{"update-cpuset-fill-missing", "v1.update", own("cpuset"), `null`, fixture{{"d", "cpuset/n"}, {"f", "cpuset/n/cpuset.cpus", ""}}},
		{"update-write-missing-file", "v1.update", own("pids"), `{"pids":{"limit":5}}`, fixture{{"d", "pids/n"}}},
		{"install-none", "v1.install", "", `null`, nil},
		{"install-memory", "v1.install", "", `null`, fixture{{"d", "memory"}}},
		{"install-all", "v1.install", "", `null`, fixture{{"d", "memory"}, {"d", "cpu"}, {"d", "pids"}, {"d", "devices"}, {"d", "cpuacct"}}},
		{"install-unified", "v1.install", "", `{"unified":{"x":"y"}}`, fixture{{"d", "memory"}}},
		{"install-skip-error", "v1.install", "", `{"pids":{"limit":4}}`, fixture{{"d", "memory"}}},
		{"install-set-error", "v1.install", "", `{"memory":{"limit":4}}`, fixture{{"d", "memory"}, {"d", "cpu"}}},
		{"install-precreated", "v1.install", "", fullRes, append(v1Files(all...), []string{"d", "devices/n"})},
		{"uninstall", "v1.uninstall", own("memory", "cpu", "pids"), `null`, fixture{{"d", "memory/n"}, {"d", "cpu/n"}, {"d", "devices/n"}}},
		{"uninstall-notempty", "v1.uninstall", own("cpu"), `null`, fixture{{"d", "cpu/n/child"}}},
		{"read", "v1.read", "", `null`, fixture{{"f", "cpu/n/cpu.cfs_quota_us", "50000\n"}, {"f", "cpu/n/cpu.cfs_period_us", "100000\n"}, {"f", "cpuacct/n/cpuacct.usage", " 123456789\n"}, {"f", "cpuset/n/cpuset.cpus", "0-3,6\n"}, {"f", "memory/n/memory.limit_in_bytes", "9223372036854771712\n"}}},
		{"read-missing", "v1.read", "", `null`, nil},
		{"read-bad", "v1.read", "", `null`, fixture{{"f", "cpu/n/cpu.cfs_quota_us", "x"}, {"d", "cpu/n/cpu.cfs_period_us"}, {"f", "cpuacct/n/cpuacct.usage", "-1"}, {"f", "cpuset/n/cpuset.cpus", "4-2"}, {"f", "memory/n/memory.limit_in_bytes", ""}}},
		{"devices", "v1.devices", `[{"type":"c","major":1,"minor":3,"access":"rwm"},{"type":"b","major":-1,"minor":-1,"access":"r"}]`, `null`, fixture{{"f", "devices/n/devices.list", "a *:* rwm\n"}, {"f", "devices/n/devices.deny", ""}, {"f", "devices/n/devices.allow", ""}}},
		{"devices-not-all", "v1.devices", `[{"type":"c","major":1,"minor":3,"access":"r"}]`, `null`, fixture{{"f", "devices/n/devices.list", "c 1:3 rwm\n"}, {"f", "devices/n/devices.deny", "x"}, {"f", "devices/n/devices.allow", ""}}},
		{"devices-unmounted", "v1.devices", `[]`, `null`, nil},
		{"devices-no-list", "v1.devices", `[]`, `null`, fixture{{"d", "devices/n"}}},
		{"createController", "createController", "pids", `null`, fixture{{"d", "pids"}}},
		{"createController-missing", "createController", "pids", `null`, nil},
		{"createController-file", "createController", "pids", `null`, fixture{{"f", "pids", "x"}}},
		{"createController-blocked", "createController", "pids", `null`, fixture{{"f", "pids/n", "x"}}},
		{"fillFromAncestor", "fillFromAncestor", "a/b/c/x", `null`, fixture{{"f", "x", "top"}, {"f", "a/b/c/x", ""}, {"f", "a/x", ""}}},
		{"fillFromAncestor-set", "fillFromAncestor", "a/b/c/x", `null`, fixture{{"f", "a/b/c/x", " v \n"}}},
		{"fillFromAncestor-missing", "fillFromAncestor", "a/b/c/x", `null`, fixture{{"f", "a/b/c/x", ""}}},
	}
	v2Files := func(path string, files ...string) fixture {
		fx := fixture{{"d", path}}
		for _, f := range files {
			fx = append(fx, []string{"f", path + "/" + f, "old"})
		}
		return fx
	}
	v2All := []string{"cpu.weight", "cpu.max", "cpuset.cpus", "cpuset.mems", "memory.swap.max", "memory.max", "memory.low", "pids.max", "io.weight", "io.max", "hugetlb.2MB.limit_in_bytes", "memory.high", "cgroup.freeze"}
	v2Res := `{"memory":{"limit":1000,"reservation":500,"swap":3000},"cpu":{"shares":1024,"quota":50000,"cpus":"0-1","mems":"0"},"blockIO":{"weight":500,"weightDevice":[{"major":8,"minor":0,"weight":100}],"throttleReadBpsDevice":[{"major":8,"minor":0,"rate":10}],"throttleWriteBpsDevice":[{"major":8,"minor":0,"rate":20}],"throttleReadIOPSDevice":[{"major":8,"minor":0,"rate":30}],"throttleWriteIOPSDevice":[{"major":8,"minor":0,"rate":40}]},"pids":{"limit":-1},"hugepageLimits":[{"pageSize":"2MB","limit":0}],"unified":{"memory.high":"777"}}`
	allCtrls := `["cpu","cpuset","io","memory","pids","hugetlb"]`
	cases = append(cases,
		v1Case{"v2-update-full", "v2.update", allCtrls, v2Res, v2Files("g", v2All...)},
		v1Case{"v2-update-bfq", "v2.update", allCtrls, `{"blockIO":{"weight":500,"weightDevice":[{"major":8,"minor":0,"weight":100},{"major":8,"minor":16}]}}`, append(v2Files("g", "io.weight"), []string{"f", "g/io.bfq.weight", "default 100\n"})},
		v1Case{"v2-update-bfq-single", "v2.update", allCtrls, `{"blockIO":{"weight":500,"weightDevice":[{"major":8,"minor":0,"weight":100}]}}`, append(v2Files("g", "io.weight"), []string{"f", "g/io.bfq.weight", "100\n"})},
		v1Case{"v2-update-cpu-period", "v2.update", allCtrls, `{"cpu":{"period":5000}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-cpu-quota-zero", "v2.update", allCtrls, `{"cpu":{"quota":0,"period":0,"shares":0}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-swap-zero", "v2.update", allCtrls, `{"memory":{"limit":100,"swap":100}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-swap-nolimit", "v2.update", allCtrls, `{"memory":{"swap":100}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-swap-bad", "v2.update", allCtrls, `{"memory":{"limit":100,"swap":50}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-missing-mandatory", "v2.update", `["cpu"]`, `{}`, v2Files("g", v2All...)},
		v1Case{"v2-update-missing-hugetlb", "v2.update", `["cpu","cpuset","io","memory","pids"]`, `{"hugepageLimits":[{"pageSize":"2MB","limit":0}]}`, v2Files("g", v2All...)},
		v1Case{"v2-update-missing-hugetlb-ok", "v2.update", `["cpu","cpuset","io","memory","pids"]`, `{}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-slash", "v2.update", allCtrls, `{"unified":{"a/b":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-missing", "v2.update", allCtrls, `{"unified":{"memory.nope":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-nodot", "v2.update", allCtrls, `{"unified":{"nodot":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-controller", "v2.update", allCtrls, `{"unified":{"rdma.max":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-cgroup", "v2.update", allCtrls, `{"unified":{"cgroup.nope":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-update-unified-ok", "v2.update", allCtrls, `{"unified":{"cgroup.freeze":"1"}}`, v2Files("g", v2All...)},
		v1Case{"v2-install-new", "v2.install", allCtrls, `null`, fixture{{"f", "cgroup.subtree_control", ""}}},
		v1Case{"v2-install-new-res", "v2.install", allCtrls, `{"pids":{"limit":3}}`, fixture{{"f", "cgroup.subtree_control", ""}}},
		v1Case{"v2-install-existing", "v2.install", allCtrls, `{"memory":{"limit":100,"swap":300},"pids":{"limit":3}}`, append(v2Files("g", "memory.swap.max"), []string{"f", "cgroup.subtree_control", ""})},
		v1Case{"v2-install-existing-bad", "v2.install", allCtrls, `{"memory":{"swap":300}}`, append(v2Files("g"), []string{"f", "cgroup.subtree_control", ""})},
		v1Case{"v2-install-no-subtree", "v2.install", allCtrls, `null`, nil},
		v1Case{"v2-uninstall", "v2.uninstall", `["$ROOT/x","$ROOT/x/y"]`, `null`, fixture{{"d", "x/y"}}},
		v1Case{"v2-uninstall-gone", "v2.uninstall", `["$ROOT/x"]`, `null`, nil},
		v1Case{"v2-read", "v2.read", "", `null`, fixture{{"f", "g/cpu.max", "50000 100000\n"}, {"f", "g/cpu.stat", "usage_usec 12\nuser_usec 5\n"}, {"f", "g/cpuset.cpus.effective", "0-3\n"}, {"f", "g/memory.max", "1048576\n"}}},
		v1Case{"v2-read-parent", "v2.read", "", `null`, fixture{{"f", "cpu.max", "20000 50000\n"}, {"f", "g/cpu.max", "max 100000\n"}, {"f", "g/cpu.stat", "user_usec 5\n"}, {"f", "memory.max", "4096\n"}, {"f", "g/memory.max", "max\n"}}},
		v1Case{"v2-read-parent-max", "v2.read", "", `null`, fixture{{"f", "cpu.max", "max 50000\n"}, {"f", "g/cpu.max", "max 100000\n"}, {"f", "memory.max", "max\n"}, {"f", "g/memory.max", "max\n"}, {"f", "g/cpu.stat", "bad\n"}}},
		v1Case{"v2-read-parent-missing", "v2.read", "", `null`, fixture{{"f", "g/cpu.max", "max 100000\n"}, {"f", "g/memory.max", "max\n"}, {"f", "g/cpu.stat", "usage_usec -3\n"}}},
		v1Case{"v2-read-parent-bad", "v2.read", "", `null`, fixture{{"f", "cpu.max", "garbage"}, {"f", "g/cpu.max", "max 100000\n"}, {"f", "memory.max", "x"}, {"f", "g/memory.max", "max\n"}}},
		v1Case{"v2-read-missing", "v2.read", "", `null`, nil},
		v1Case{"v2-new", "v2.new", "/a/b", `null`, fixture{{"f", "cgroup.controllers", "cpuset cpu io memory hugetlb pids rdma misc\n"}}},
		v1Case{"v2-new-missing", "v2.new", "/a/b", `null`, nil},
		v1Case{"compat", "compat", "", `{"memory":{"limit":100},"pids":{"limit":5},"cpu":{"shares":2}}`, nil},
		v1Case{"compat-nil", "compat", "", `null`, nil},
		v1Case{"compat-files", "compat", "", `{"memory":{"limit":100},"pids":{"limit":5},"cpu":{"shares":2,"quota":1000}}`, v2Files("system.slice/runsc-n.scope", "memory.max", "pids.max", "cpu.weight", "cpu.max")},
		v1Case{"compat-bad", "compat", "", `{"memory":{"swap":5}}`, v2Files("system.slice/runsc-n.scope", "memory.max")},
	)
	for _, c := range cases {
		var o string
		var err error
		var errs []string
		// The first error of v2 Update depends on map order when several
		// mandatory controllers are missing.
		if c.name == "v2-update-missing-mandatory" {
			errs = errSet(func() error {
				applyFixture(c.setup)
				cg := &cgroupV2{Mountpoint: root, Path: "/g"}
				json.Unmarshal([]byte(c.arg), &cg.Controllers)
				return cg.Update(parseRes(c.res))
			})
		}
		applyFixture(c.setup)
		res := parseRes(c.res)
		switch c.call {
		case "v1.update", "v1.install", "v1.uninstall", "v1.read", "v1.devices":
			cg := &cgroupV1{Name: "n", Own: map[string]bool{}}
			if c.arg != "" && c.call != "v1.devices" {
				json.Unmarshal([]byte(c.arg), &cg.Own)
			}
			switch c.call {
			case "v1.update":
				err = cg.Update(res)
			case "v1.install":
				err = cg.Install(res)
				if err == nil {
					o = jsonOf(cg.Own)
				}
			case "v1.uninstall":
				err = cg.Uninstall()
			case "v1.read":
				o = readAll(cg)
			case "v1.devices":
				var rules []DeviceRule
				json.Unmarshal([]byte(c.arg), &rules)
				err = cg.AllowDevices(rules)
			}
		case "createController":
			cg := &cgroupV1{Name: "n", Own: map[string]bool{}}
			skip, cerr := createController(cg, c.arg)
			o, err = strconv.FormatBool(skip), cerr
		case "fillFromAncestor":
			v, ferr := fillFromAncestor(filepath.Join(root, c.arg))
			o, err = v, ferr
		case "v2.update", "v2.install", "v2.uninstall", "v2.read":
			cg := &cgroupV2{Mountpoint: root, Path: "/g"}
			if c.call == "v2.uninstall" {
				json.Unmarshal([]byte(strings.ReplaceAll(c.arg, "$ROOT", root)), &cg.Own)
			} else if c.arg != "" {
				json.Unmarshal([]byte(c.arg), &cg.Controllers)
			}
			switch c.call {
			case "v2.update":
				err = cg.Update(res)
			case "v2.install":
				err = cg.Install(res)
				o = strings.ReplaceAll(jsonOf(cg.Own), root, "$ROOT")
			case "v2.uninstall":
				err = cg.Uninstall()
			case "v2.read":
				o = readAll(cg)
			}
		case "v2.new":
			cg, nerr := newCgroupV2(root, c.arg, false)
			if nerr == nil {
				o = strings.ReplaceAll(jsonOf(cg), root, "$ROOT")
			}
			err = nerr
		case "compat":
			cg := &cgroupSystemd{Name: "n", ScopePrefix: "runsc", Parent: "system.slice", cgroupV2: cgroupV2{Mountpoint: root, Path: "/system.slice/runsc-n.scope"}}
			err = InstallSubcontainerCompatDir(cg, res)
			o = strings.ReplaceAll(jsonOf(cg.Own), root, "$ROOT")
			if err == nil {
				err = InstallSubcontainerCompatDir(cg, nil)
				o += " " + strings.ReplaceAll(jsonOf(cg.Own), root, "$ROOT")
			}
		default:
			panic(c.call)
		}
		line(fsLine{Op: "fs", Name: c.name, Setup: c.setup, Call: c.call, Arg: c.arg, Res: c.res, Out: o, Err: pinErr(errStr(err), errs), Errs: errs, Tree: dumpTree()})
	}
}

func readAll(cg Cgroup) string {
	var s []string
	q, err := cg.CPUQuota()
	s = append(s, fmt.Sprintf("quota=%d/%s", q, errStr(err)))
	p, err := cg.CPUPeriod()
	s = append(s, fmt.Sprintf("period=%d/%s", p, errStr(err)))
	u, err := cg.CPUUsage()
	s = append(s, fmt.Sprintf("usage=%d/%s", u, errStr(err)))
	n, err := cg.NumCPU()
	s = append(s, fmt.Sprintf("ncpu=%d/%s", n, errStr(err)))
	m, err := cg.MemoryLimit()
	s = append(s, fmt.Sprintf("mem=%d/%s", m, errStr(err)))
	return strings.Join(s, " ")
}
