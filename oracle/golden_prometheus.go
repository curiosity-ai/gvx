package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/prometheus"
)

func init() { registerGolden("prometheus", goldenPrometheus) }

// goldenPrometheus writes the golden files of pkg/prometheus.
//
// write.txt: export cases, one block each (see promWriteCases).
// numbers.txt: Number methods, WriteInteger, and WriteHex (see promNumbers).
// labels.txt: OrderedLabels merges (see promLabels).
// verify.txt: Verifier runs, written by TestGoldenPrometheusVerify
// (prometheus_golden_test.go) inside a synctest bubble so time.Now is fixed.
func goldenPrometheus(dir string) error {
	if err := createText(filepath.Join(dir, "write.txt"), promWriteCases); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "numbers.txt"), promNumbers); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "labels.txt"), promLabels); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenPrometheusVerify$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_PROMETHEUS="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// promMap renders a label map as sorted hex(key)=hex(value) pairs joined by
// ",", "{}" when empty, and "nil" for a nil map.
func promMap(m map[string]string) string { return mapText(m) }

// promNum renders a Number as <int>:<float64 bits in hex>.
func promNum(n *prometheus.Number) string {
	return fmt.Sprintf("%d:%x", n.Int, math.Float64bits(n.Float))
}

// promData renders one Data value:
//
//	<labels> <external labels> N <number>
//	<labels> <external labels> H <total> <min> <max> <ssd> <bound>/<samples>,...|-
//	<labels> <external labels> B <number> H ...   (both set)
//	<labels> <external labels> E                  (neither set)
func promData(d *prometheus.Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", promMap(d.Labels), promMap(d.ExternalLabels))
	switch {
	case d.Number != nil && d.HistogramValue != nil:
		fmt.Fprintf(&b, " B %s", promNum(d.Number))
	case d.Number != nil:
		fmt.Fprintf(&b, " N %s", promNum(d.Number))
	case d.HistogramValue == nil:
		b.WriteString(" E")
	}
	if h := d.HistogramValue; h != nil {
		fmt.Fprintf(&b, " H %s %s %s %s ", promNum(&h.Total), promNum(&h.Min), promNum(&h.Max), promNum(&h.SumOfSquaredDeviations))
		if len(h.Buckets) == 0 {
			b.WriteString("-")
		}
		for i, bk := range h.Buckets {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, "%s/%d", promNum(&bk.UpperBound), bk.Samples)
		}
	}
	return b.String()
}

// promMetric renders a Metric as <hex name> <type> <hex help>, with "-" for
// empty strings.
func promMetric(m *prometheus.Metric) string {
	return fmt.Sprintf("%s %d %s", promHex(m.Name), m.Type, promHex(m.Help))
}

func promHex(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

var promZones = []*time.Location{time.UTC, time.FixedZone("", -7*3600-30*60), time.FixedZone("XYZ", 5*3600), time.FixedZone("", 0), time.FixedZone("UTC", 0)}

// promTime renders a time as <unix sec> <nsec> <offset sec> <hex zone name>.
func promTime(t time.Time) string {
	name, off := t.Zone()
	return fmt.Sprintf("%d %d %d %s", t.Unix(), t.Nanosecond(), off, promHex(name))
}

func promRandTime(r *rand.Rand) time.Time {
	sec := int64(r.IntN(2*4102444800)) - 2208988800 // 1900 to 2100
	if r.IntN(4) == 0 {
		sec = int64(r.IntN(10)) - 5
	}
	nsec := int64(r.IntN(1e9))
	switch r.IntN(4) {
	case 0:
		nsec = 0
	case 1:
		nsec = int64(r.IntN(1000)) * 1e6
	}
	return time.Unix(sec, nsec).In(promZones[r.IntN(len(promZones))])
}

var promLabelStrings = []string{"a", "b", "c", "zz", "le", "A", "a_b", "x\"y", "back\\slash", "new\nline", "é", "日本", "🙂", "tab\t", "", "quote\"", "0", "Z"}

func promRandString(r *rand.Rand) string {
	return promLabelStrings[r.IntN(len(promLabelStrings))]
}

func promRandLabels(r *rand.Rand, allowBad bool) map[string]string {
	switch r.IntN(5) {
	case 0:
		return nil
	case 1:
		return map[string]string{}
	}
	m := map[string]string{}
	for i := r.IntN(4); i >= 0; i-- {
		k := promRandString(r)
		if !allowBad && (k == "" || k == "le") {
			continue
		}
		m[k] = promRandString(r)
	}
	return m
}

func promRandFloat(r *rand.Rand) float64 {
	switch r.IntN(14) {
	case 0:
		return math.NaN()
	case 1:
		return math.Inf(1)
	case 2:
		return math.Inf(-1)
	case 3:
		return math.Copysign(0, -1)
	case 4:
		return float64(r.IntN(1<<22)) / float64(int(1)<<r.IntN(30)) // exact binary fractions, including %f ties
	case 5:
		return math.Float64frombits(r.Uint64())
	case 6:
		return 1e300 * r.Float64()
	case 7:
		return float64(r.IntN(1000)) - 500
	case 8:
		return r.Float64() * 1e-7
	case 9:
		return 1.0
	default:
		return r.NormFloat64() * math.Pow(10, float64(r.IntN(20)-5))
	}
}

func promRandInt(r *rand.Rand) int64 {
	switch r.IntN(6) {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return int64(r.Uint64()>>1) * (int64(r.IntN(2))*2 - 1)
	case 3:
		return math.MaxInt64
	default:
		return int64(r.IntN(2000)) - 1000
	}
}

func promRandNumber(r *rand.Rand) prometheus.Number {
	switch r.IntN(5) {
	case 0, 1:
		return prometheus.Number{Int: promRandInt(r)}
	case 2, 3:
		return prometheus.Number{Float: promRandFloat(r)}
	default:
		return prometheus.Number{Int: promRandInt(r), Float: promRandFloat(r)}
	}
}

// promWriteCases writes export cases. Each block:
//
//	case <n>
//	header <hex CommentHeader>|-
//	written nil|{}|<hex name>,...        ExportOptions.MetricsWritten before
//	metric <idx> <metric>                 see promMetric
//	snap <idx> <time> <hex prefix>|- <extra labels>
//	data <snap> <metric> <data>           see promData
//	out <n> <hex output>                  the return value and bytes written
//	after <hex name>,...|-                 MetricsWritten after, sorted
//	end
//
// Snapshots live in one array, so sorting them by address keeps index order.
func promWriteCases(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(101, 102))
	names := []string{"m", "metric_a", "metric_b", "a", "zz", "pre_m", "h", "x:y"}
	for c := 0; c < 400; c++ {
		fmt.Fprintf(w, "case %d\n", c)
		var opts prometheus.ExportOptions
		switch r.IntN(4) {
		case 0:
			opts.CommentHeader = "Header line\nsecond line\n\"quoted\" é"
		case 1:
			opts.CommentHeader = "single"
		}
		fmt.Fprintf(w, "header %s\n", promHex(opts.CommentHeader))
		switch r.IntN(4) {
		case 0:
			opts.MetricsWritten = map[string]bool{}
			fmt.Fprintf(w, "written {}\n")
		case 1:
			opts.MetricsWritten = map[string]bool{names[r.IntN(len(names))]: true, names[r.IntN(len(names))]: true}
			var ks []string
			for k := range opts.MetricsWritten {
				ks = append(ks, promHex(k))
			}
			sort.Strings(ks)
			fmt.Fprintf(w, "written %s\n", strings.Join(ks, ","))
		default:
			fmt.Fprintf(w, "written nil\n")
		}
		var metrics []*prometheus.Metric
		for i := r.IntN(5); i >= 0; i-- {
			m := &prometheus.Metric{Name: names[r.IntN(len(names))], Type: prometheus.Type(r.IntN(4))}
			if r.IntN(10) == 0 {
				m.Type = prometheus.Type(7)
			}
			switch r.IntN(4) {
			case 0:
				m.Help = "Help text with \"quotes\", back\\slash and\nnewline é"
			case 1, 2:
				m.Help = "Simple help."
			}
			fmt.Fprintf(w, "metric %d %s\n", len(metrics), promMetric(m))
			metrics = append(metrics, m)
		}
		nsnap := 1
		if r.IntN(3) == 0 {
			nsnap = 2 + r.IntN(3)
		}
		if r.IntN(40) == 0 {
			nsnap = 0
		}
		snaps := make([]prometheus.Snapshot, nsnap)
		sopts := map[*prometheus.Snapshot]prometheus.SnapshotExportOptions{}
		for i := range snaps {
			s := &snaps[i]
			s.When = promRandTime(r)
			var so prometheus.SnapshotExportOptions
			if r.IntN(3) == 0 {
				so.ExporterPrefix = []string{"pre_", "x_", "pre_m"}[r.IntN(3)]
			}
			if r.IntN(2) == 0 {
				so.ExtraLabels = promRandLabels(r, r.IntN(6) == 0)
			}
			sopts[s] = so
			fmt.Fprintf(w, "snap %d %s %s %s\n", i, promTime(s.When), promHex(so.ExporterPrefix), promMap(so.ExtraLabels))
		}
		for i := range snaps {
			for j := r.IntN(6); j > 0; j-- {
				mi := r.IntN(len(metrics))
				m := metrics[mi]
				d := &prometheus.Data{Metric: m}
				bad := r.IntN(8) == 0
				d.Labels = promRandLabels(r, bad)
				if r.IntN(3) == 0 {
					d.ExternalLabels = promRandLabels(r, bad)
				}
				if m.Type == prometheus.TypeHistogram {
					h := &prometheus.Histogram{Total: promRandNumber(r), Min: promRandNumber(r), Max: promRandNumber(r), SumOfSquaredDeviations: promRandNumber(r)}
					for k := r.IntN(5); k > 0; k-- {
						h.Buckets = append(h.Buckets, prometheus.Bucket{UpperBound: promRandNumber(r), Samples: r.Uint64() >> uint(r.IntN(64))})
					}
					d.HistogramValue = h
				} else {
					n := promRandNumber(r)
					d.Number = &n
				}
				snaps[i].Data = append(snaps[i].Data, d)
				fmt.Fprintf(w, "data %d %d %s\n", i, mi, promData(d))
			}
		}
		var out strings.Builder
		n, err := prometheus.Write(&out, opts, sopts)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "out %d %x\n", n, out.String())
		var after []string
		for k := range opts.MetricsWritten {
			after = append(after, promHex(k))
		}
		sort.Strings(after)
		if len(after) == 0 {
			after = []string{"-"}
		}
		fmt.Fprintf(w, "after %s\nend\n", strings.Join(after, ","))
	}
	// One large export crosses the 32 KiB flush threshold several times.
	fmt.Fprintf(w, "case big\nheader -\nwritten nil\n")
	m := &prometheus.Metric{Name: "big_metric", Type: prometheus.TypeCounter, Help: "Big."}
	fmt.Fprintf(w, "metric 0 %s\n", promMetric(m))
	snaps := make([]prometheus.Snapshot, 1)
	snaps[0].When = time.Unix(1700000000, 123456789).UTC()
	fmt.Fprintf(w, "snap 0 %s - nil\n", promTime(snaps[0].When))
	for i := 0; i < 3000; i++ {
		d := prometheus.LabeledIntData(m, map[string]string{"i": fmt.Sprint(i), "pad": strings.Repeat("p", i%40)}, int64(i)*7919)
		snaps[0].Add(d)
		fmt.Fprintf(w, "data 0 0 %s\n", promData(d))
	}
	var out strings.Builder
	n, err := prometheus.Write(&out, prometheus.ExportOptions{}, map[*prometheus.Snapshot]prometheus.SnapshotExportOptions{&snaps[0]: {}})
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "out %d %x\nafter -\nend\n", n, out.String())
}

func promPanic(fn func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	fn()
	return ""
}

// promNumbers writes Number checks:
//
//	num <number> <hex String> <IsInteger> <ToFloat bits>
//	cmp <a> <b> <SameType> <GreaterThan>|panic:<hex message>
//	newint <v> <number>
//	newfloat <bits> <number>
//	int <v> <hex WriteInteger output> <n>|panic:<hex message>
//	hex <v> <hex WriteHex output> <n>
func promNumbers(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(111, 112))
	var nums []prometheus.Number
	for _, f := range []float64{0, 1, -1, 0.5, 1e300, -1e300, math.NaN(), math.Inf(1), math.Inf(-1), math.Copysign(0, -1),
		math.MaxInt64, math.MinInt64, -9.223372036854775e18, 9.223372036854775e18, 4.5, 1e15 + 0.5, 0.0078125, 2.5e-7, 5e-324, math.MaxFloat64} {
		nums = append(nums, prometheus.Number{Float: f})
	}
	for _, i := range []int64{0, 1, -1, 1 << 30, 1<<30 - 1, math.MaxInt64, math.MinInt64 + 1, 1234567890123} {
		nums = append(nums, prometheus.Number{Int: i})
	}
	for i := 0; i < 300; i++ {
		nums = append(nums, promRandNumber(r))
	}
	for i := range nums {
		n := &nums[i]
		fmt.Fprintf(w, "num %s %x %t %x\n", promNum(n), n.String(), n.IsInteger(), math.Float64bits(n.ToFloat()))
	}
	for i := 0; i < 400; i++ {
		a, b := &nums[r.IntN(len(nums))], &nums[r.IntN(len(nums))]
		if i < 60 {
			b = &nums[r.IntN(28)]
			a = &nums[r.IntN(28)]
		}
		var gt bool
		res := ""
		if msg := promPanic(func() { gt = a.GreaterThan(b) }); msg != "" {
			res = "panic:" + hex.EncodeToString([]byte(msg))
		} else {
			res = fmt.Sprint(gt)
		}
		fmt.Fprintf(w, "cmp %s %s %t %s\n", promNum(a), promNum(b), a.SameType(b), res)
	}
	for _, v := range []int64{0, 1, 2, -1, math.MaxInt64} {
		fmt.Fprintf(w, "newint %d %s\n", v, promNum(prometheus.NewInt(v)))
	}
	for _, v := range []float64{0, 1, 2, math.NaN(), math.Inf(1), math.Inf(-1), math.Copysign(0, -1), 0.5} {
		fmt.Fprintf(w, "newfloat %x %s\n", math.Float64bits(v), promNum(prometheus.NewFloat(v)))
	}
	ints := []int64{0, 1, 9, 10, 11, 99, 100, 101, -1, -10, 1 << 62, math.MaxInt64, math.MinInt64 + 1, math.MinInt64, 1e18, 1e18 - 1, -1e18}
	for i := 0; i < 100; i++ {
		ints = append(ints, int64(r.Uint64()))
	}
	for _, v := range ints {
		var b strings.Builder
		var n int
		if msg := promPanic(func() { n, _ = prometheus.WriteInteger(&b, v) }); msg != "" {
			fmt.Fprintf(w, "int %d %x panic:%x\n", v, b.String(), msg)
		} else {
			fmt.Fprintf(w, "int %d %x %d\n", v, b.String(), n)
		}
	}
	hexes := []uint64{0, 1, 15, 16, 17, 255, 256, 1 << 60, 1<<60 - 1, math.MaxUint64, 0x0123456789abcdef, 1 << 63}
	for i := 0; i < 100; i++ {
		hexes = append(hexes, r.Uint64()>>uint(r.IntN(64)))
	}
	for _, v := range hexes {
		var b strings.Builder
		var n int
		if msg := promPanic(func() { n, _ = prometheus.WriteHex(&b, v) }); msg != "" {
			fmt.Fprintf(w, "hex %d %x panic:%x\n", v, b.String(), msg)
		} else {
			fmt.Fprintf(w, "hex %d %x %d\n", v, b.String(), n)
		}
	}
}

// promLabels writes OrderedLabels merges:
//
//	labels <map>;<map>;...   (each map as promMap; "-" for no maps)
//	out <hex key>=<hex value>,...|-  then err <hex error>|ok
func promLabels(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(121, 122))
	cases := [][]map[string]string{
		nil,
		{nil},
		{{}},
		{{"a": "1"}, nil, {"b": "2"}},
		{{"le": "1"}, {"le": "2"}},
		{{"le": ""}, {"le": "2"}},
		{{"le": "x", "a": "1"}, {"b": "2"}},
		{{"a": "1"}, {"a": "2"}},
		{{"a": "1", "c": "3"}, {"c": "4"}},
		{{"b": "1"}, {"a": "1", "c": "1"}, {"b": "2"}},
		{{"": "x"}},
		{{"a": "1"}, {"": "x"}},
		{{"z": "1", "y": "2", "x": "3"}, {"w": "4"}, {"le": "+Inf"}},
		{{"é": "1", "z": "2", "日本": "3", "🙂": "4", "￿": "5"}},
	}
	for i := 0; i < 300; i++ {
		var ms []map[string]string
		for j := r.IntN(5); j > 0; j-- {
			ms = append(ms, promRandLabels(r, r.IntN(3) == 0))
		}
		cases = append(cases, ms)
	}
	for _, ms := range cases {
		var parts []string
		for _, m := range ms {
			parts = append(parts, promMap(m))
		}
		if len(parts) == 0 {
			parts = []string{"-"}
		}
		fmt.Fprintf(w, "labels %s\n", strings.Join(parts, ";"))
		var out []string
		res := "ok"
		for l := range prometheus.OrderedLabels(ms...) {
			if l.Error != nil {
				res = hex.EncodeToString([]byte(l.Error.Error()))
				continue
			}
			out = append(out, hex.EncodeToString([]byte(l.Key))+"="+hex.EncodeToString([]byte(l.Value)))
		}
		if len(out) == 0 {
			out = []string{"-"}
		}
		fmt.Fprintf(w, "out %s\nerr %s\n", strings.Join(out, ","), res)
	}
}
