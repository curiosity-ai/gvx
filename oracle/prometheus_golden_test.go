package main

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	pb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/pkg/prometheus"
)

// TestGoldenPrometheusVerify writes verify.txt when GVX_GOLDEN_PROMETHEUS
// names a directory. Verifier.Verify compares snapshot times with time.Now,
// so it runs in a synctest bubble whose clock starts at 2000-01-01 UTC.
//
// Each scenario:
//
//	scenario <name>
//	reg <hex proto.Marshal(MetricRegistration)>
//	new ok|<hex error>
//	snap <ns relative to now> <data count>      then the data lines:
//	data <metric> <data>                        see promMetric and promData
//	verify ok|<hex error>|panic:<hex message>
//	sleep <ns>                                  advances the clock
//	end
func TestGoldenPrometheusVerify(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_PROMETHEUS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_PROMETHEUS is not set")
	}
	// Error texts print times in time.Local; pin it so TZ cannot change them.
	time.Local = time.UTC
	var err error
	synctest.Test(t, func(t *testing.T) {
		err = createText(filepath.Join(dir, "verify.txt"), promVerifyScenarios)
	})
	if err != nil {
		t.Fatal(err)
	}
}

type promVerifyStep struct {
	sleep time.Duration
	when  time.Duration // relative to time.Now
	data  []*prometheus.Data
}

type promScenario struct {
	name  string
	reg   *pb.MetricRegistration
	steps []promVerifyStep
}

func promMeta(name string, typ pb.MetricMetadata_Type, cumulative bool, desc string, fields map[string][]string, order []string, bounds []int64) *pb.MetricMetadata {
	m := &pb.MetricMetadata{Name: "/" + name, PrometheusName: name, Description: desc, Cumulative: cumulative, Type: typ, DistributionBucketLowerBounds: bounds}
	for _, f := range order {
		m.Fields = append(m.Fields, &pb.MetricMetadata_Field{FieldName: f, AllowedValues: fields[f]})
	}
	return m
}

func promReg(ms ...*pb.MetricMetadata) *pb.MetricRegistration {
	return &pb.MetricRegistration{Metrics: ms}
}

func promVerifyScenarios(w *bufio.Writer) {
	counter := promMeta("ctr", pb.MetricMetadata_TYPE_UINT64, true, "A counter.", map[string][]string{"f": {"a", "b"}, "g": {"x", "y", "z"}}, []string{"f", "g"}, nil)
	gauge := promMeta("gauge", pb.MetricMetadata_TYPE_UINT64, false, "A gauge.", nil, nil, nil)
	hist := promMeta("hist", pb.MetricMetadata_TYPE_DISTRIBUTION, false, "A histogram.", map[string][]string{"f": {"a", "b"}}, []string{"f"}, []int64{0, 10, 100})
	hist1 := promMeta("hist1", pb.MetricMetadata_TYPE_DISTRIBUTION, true, "", nil, nil, []int64{5})
	good := promReg(counter, gauge, hist, hist1)

	wantMetric := func(m *pb.MetricMetadata) *prometheus.Metric {
		typ := prometheus.TypeGauge
		if m.Type == pb.MetricMetadata_TYPE_DISTRIBUTION {
			typ = prometheus.TypeHistogram
		} else if m.Cumulative {
			typ = prometheus.TypeCounter
		}
		return &prometheus.Metric{Name: m.PrometheusName, Type: typ, Help: m.Description}
	}
	num := func(m *pb.MetricMetadata, labels map[string]string, n prometheus.Number) *prometheus.Data {
		return &prometheus.Data{Metric: wantMetric(m), Labels: labels, Number: &n}
	}
	bounds := func(m *pb.MetricMetadata) []prometheus.Number {
		var bs []prometheus.Number
		for _, b := range m.DistributionBucketLowerBounds {
			bs = append(bs, prometheus.Number{Int: b})
		}
		return append(bs, prometheus.Number{Float: math.Inf(1)})
	}
	histo := func(m *pb.MetricMetadata, labels map[string]string, samples []uint64, total, min, max, ssd prometheus.Number) *prometheus.Data {
		h := &prometheus.Histogram{Total: total, Min: min, Max: max, SumOfSquaredDeviations: ssd}
		for i, b := range bounds(m) {
			s := uint64(0)
			if i < len(samples) {
				s = samples[i]
			}
			h.Buckets = append(h.Buckets, prometheus.Bucket{UpperBound: b, Samples: s})
		}
		return &prometheus.Data{Metric: wantMetric(m), Labels: labels, HistogramValue: h}
	}
	I := func(v int64) prometheus.Number { return prometheus.Number{Int: v} }
	F := func(v float64) prometheus.Number { return prometheus.Number{Float: v} }
	fa := map[string]string{"f": "a", "g": "x"}
	fb := map[string]string{"f": "b", "g": "z"}
	ha := map[string]string{"f": "a"}
	hb := map[string]string{"f": "b"}
	step := func(when time.Duration, data ...*prometheus.Data) promVerifyStep {
		return promVerifyStep{when: when, data: data}
	}
	sleep := func(d time.Duration) promVerifyStep { return promVerifyStep{sleep: d} }

	scenarios := []promScenario{
		{"empty-registration", promReg(), []promVerifyStep{step(0), step(-time.Second, num(gauge, nil, I(1)))}},
		{"no-name", promReg(&pb.MetricMetadata{PrometheusName: "x"}), nil},
		{"no-prom-name", promReg(&pb.MetricMetadata{Name: "/x"}), nil},
		{"process-name", promReg(promMeta("process_open_fds", 0, false, "", nil, nil, nil)), nil},
		{"meta-prefix", promReg(promMeta("meta_x", 0, false, "", nil, nil, nil)), nil},
		{"upper-initial", promReg(promMeta("Abc", 0, false, "", nil, nil, nil)), nil},
		{"digit-initial", promReg(promMeta("1abc", 0, false, "", nil, nil, nil)), nil},
		{"utf8-initial", promReg(promMeta("éabc", 0, false, "", nil, nil, nil)), nil},
		{"latin1-initial", promReg(promMeta("àx", 0, false, "", nil, nil, nil)), nil},
		{"bad-char", promReg(promMeta("ab-c", 0, false, "", nil, nil, nil)), nil},
		{"unicode-lower", promReg(promMeta("aé٣_ß", 0, false, "", nil, nil, nil)), []promVerifyStep{step(0)}},
		{"bad-upper-char", promReg(promMeta("abÉ", 0, false, "", nil, nil, nil)), nil},
		{"field-twice", promReg(promMeta("x", 0, false, "", map[string][]string{"f": {"a"}}, []string{"f", "f"}, nil)), nil},
		{"field-no-values", promReg(promMeta("x", 0, false, "", map[string][]string{"f": nil}, []string{"f"}, nil)), nil},
		{"field-dup-value", promReg(promMeta("x", 0, false, "", map[string][]string{"f": {"a", "b", "a"}}, []string{"f"}, nil)), nil},
		{"no-buckets", promReg(promMeta("x", pb.MetricMetadata_TYPE_DISTRIBUTION, false, "", nil, nil, nil)), nil},
		{"too-many-buckets", promReg(promMeta("x", pb.MetricMetadata_TYPE_DISTRIBUTION, false, "", nil, nil, make([]int64, 256))), nil},
		{"max-buckets", promReg(promMeta("x", pb.MetricMetadata_TYPE_DISTRIBUTION, false, "", nil, nil, make([]int64, 255))), []promVerifyStep{step(0)}},
		{"bad-type", promReg(promMeta("x", pb.MetricMetadata_Type(7), false, "", nil, nil, nil)), nil},
		{"twice", promReg(gauge, counter, gauge), nil},
		{"twice-bad-later", promReg(gauge, promMeta("Bad", 0, false, "", nil, nil, nil)), nil},
		{"basic", good, []promVerifyStep{
			step(-time.Second, num(counter, fa, I(1)), num(counter, fb, I(5)), num(gauge, nil, I(3)),
				histo(hist, ha, []uint64{1, 2, 3, 4}, I(100), I(-5), I(200), F(12.5)),
				histo(hist1, nil, []uint64{0, 1}, I(7), I(7), I(7), I(0))),
			step(-time.Second, num(counter, fa, I(1)), num(counter, fb, I(6)), num(gauge, nil, I(0)),
				histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), I(-5), I(200), F(13)),
				histo(hist1, nil, []uint64{1, 1}, I(9), I(2), I(7), F(4.5))),
			step(-500*time.Millisecond, num(counter, fa, I(0))),
			step(-400*time.Millisecond, num(counter, fb, I(5))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 4}, I(300), I(-5), I(200), F(13))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), I(-4), I(200), F(13))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), I(-5), I(199), F(13))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), I(-5), I(200), F(12))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), F(-5.5), I(200), F(14))),
			step(-300*time.Millisecond, histo(hist, ha, []uint64{1, 2, 3, 5}, I(300), I(-5), F(200.5), F(14))),
			step(-300*time.Millisecond, histo(hist1, nil, []uint64{1, 1}, I(9), I(2), I(7), F(4))),
			step(-300*time.Millisecond, histo(hist, hb, []uint64{9}, I(1), I(1), I(1), I(0))),
			step(-2*time.Second, num(gauge, nil, I(1))),
			step(time.Hour, num(gauge, nil, I(1))),
			step(-11*time.Second, num(gauge, nil, I(1))),
			step(-10 * time.Second),
			step(0, num(gauge, nil, I(1))),
			step(0, num(counter, fa, I(2))),
		}},
		{"bad-data", good, []promVerifyStep{
			step(0, num(gauge, nil, I(1)), &prometheus.Data{Metric: &prometheus.Metric{Name: "nope"}}),
			step(0, &prometheus.Data{Metric: &prometheus.Metric{Name: "gauge", Type: prometheus.TypeCounter, Help: "A gauge."}}),
			step(0, &prometheus.Data{Metric: &prometheus.Metric{Name: "gauge", Type: prometheus.TypeGauge, Help: "Other."}}),
			step(0, num(gauge, map[string]string{"f": "a"}, I(1))),
			step(0, num(counter, map[string]string{"f": "a"}, I(1))),
			step(0, num(counter, map[string]string{"f": "a", "h": "x"}, I(1))),
			step(0, num(counter, map[string]string{"f": "c", "g": "x"}, I(1))),
			step(0, num(counter, map[string]string{"f": "a", "g": "\"q\""}, I(1))),
			step(0, num(counter, fa, I(1)), num(counter, fa, I(2))),
			step(0, &prometheus.Data{Metric: wantMetric(gauge)}),
			step(0, &prometheus.Data{Metric: wantMetric(gauge), Number: &prometheus.Number{Int: 1}, HistogramValue: &prometheus.Histogram{}}),
			step(0, &prometheus.Data{Metric: wantMetric(gauge), HistogramValue: &prometheus.Histogram{}}),
			step(0, num(gauge, nil, F(1.5))),
			step(0, num(gauge, nil, F(math.NaN()))),
			step(0, num(gauge, nil, F(2))),
			step(0, num(hist1, nil, I(1))),
			step(0, &prometheus.Data{Metric: wantMetric(hist1), HistogramValue: &prometheus.Histogram{Buckets: []prometheus.Bucket{{}}}}),
			step(0, histo(hist1, nil, nil, I(0), I(0), I(0), I(3))),
			step(0, histo(hist1, nil, nil, I(0), I(0), I(0), prometheus.Number{Int: 3, Float: 1.5})),
			step(0, &prometheus.Data{Metric: wantMetric(hist1), HistogramValue: &prometheus.Histogram{Buckets: []prometheus.Bucket{{UpperBound: I(6)}, {UpperBound: F(math.Inf(1))}}}}),
			step(0, &prometheus.Data{Metric: wantMetric(hist1), HistogramValue: &prometheus.Histogram{Buckets: []prometheus.Bucket{{UpperBound: F(5)}, {UpperBound: F(math.Inf(1))}}}}),
			step(0, &prometheus.Data{Metric: wantMetric(hist1), HistogramValue: &prometheus.Histogram{Buckets: []prometheus.Bucket{{UpperBound: I(5)}, {UpperBound: I(math.MaxInt64)}}}}),
			step(0, num(gauge, nil, prometheus.Number{Int: 1, Float: 1})),
		}},
		{"float-counter", promReg(counter), []promVerifyStep{
			step(0, num(counter, fa, F(3))),
			step(0, num(counter, fa, I(3))),
			step(0, num(counter, fa, I(2))),
			step(0, num(counter, fa, F(4))),
		}},
		{"sleeping", promReg(gauge), []promVerifyStep{
			step(-5*time.Second, num(gauge, nil, I(1))),
			sleep(6 * time.Second),
			step(-11*time.Second, num(gauge, nil, I(1))),
			step(-10*time.Second, num(gauge, nil, I(1))),
			step(-10*time.Second-time.Nanosecond, num(gauge, nil, I(1))),
			step(time.Nanosecond, num(gauge, nil, I(1))),
		}},
	}

	// Random walks over the good registration. Most snapshots are valid and
	// carry large numbers, so the packer stores and repacks indirect values.
	r := rand.New(rand.NewPCG(131, 132))
	for s := 0; s < 30; s++ {
		sc := promScenario{name: fmt.Sprintf("walk-%d", s), reg: good}
		ctr := map[string]int64{}
		type hstate struct {
			samples       []uint64
			total, mn, mx int64
			ssd           float64
		}
		hs := map[string]*hstate{}
		h1 := &hstate{samples: make([]uint64, 2), ssd: 0.5}
		g := int64(0)
		when := -9 * time.Second
		big := func() int64 {
			if r.IntN(3) == 0 {
				return int64(r.IntN(1<<40)) + 1<<30
			}
			return int64(r.IntN(100))
		}
		for i := 0; i < 25; i++ {
			when += time.Duration(r.IntN(300)) * time.Millisecond
			var data []*prometheus.Data
			for _, f := range []string{"a", "b"} {
				for _, gv := range []string{"x", "y", "z"} {
					if r.IntN(3) == 0 {
						continue
					}
					k := f + gv
					ctr[k] += big()
					data = append(data, num(counter, map[string]string{"f": f, "g": gv}, I(ctr[k])))
				}
				if r.IntN(3) != 0 {
					st := hs[f]
					if st == nil {
						st = &hstate{samples: make([]uint64, 4), mn: 1 << 20, mx: -(1 << 20)}
						hs[f] = st
					}
					for b := range st.samples {
						st.samples[b] += uint64(big())
					}
					st.total += big()
					st.mn -= int64(r.IntN(2))
					st.mx += big()
					st.ssd += float64(r.IntN(1 << 20))
					if st.ssd == math.Trunc(st.ssd) && st.ssd < 1<<52 {
						st.ssd += 0.5
					}
					if r.IntN(4) == 0 {
						st.ssd += 1e300 * r.Float64()
					}
					data = append(data, histo(hist, map[string]string{"f": f}, st.samples, I(st.total), I(st.mn), I(st.mx), F(st.ssd)))
				}
			}
			if r.IntN(2) == 0 {
				h1.samples[r.IntN(2)] += uint64(big())
				h1.total += big()
				h1.ssd += 1
				data = append(data, histo(hist1, nil, h1.samples, I(h1.total), I(0), I(h1.total), F(h1.ssd)))
			}
			g = big()
			data = append(data, num(gauge, nil, I(g)))
			if r.IntN(6) == 0 && len(data) > 0 {
				// Corrupt one value: the verifier must reject it and keep
				// its previous state.
				d := data[r.IntN(len(data))]
				if d.Number != nil {
					n := *d.Number
					n.Int -= int64(r.IntN(1<<31)) + 1
					d.Number = &n
				} else {
					h := *d.HistogramValue
					h.Buckets = append([]prometheus.Bucket(nil), h.Buckets...)
					h.Buckets[0].Samples = 0
					h.Min = I(1 << 40)
					d.HistogramValue = &h
				}
			}
			r.Shuffle(len(data), func(i, j int) { data[i], data[j] = data[j], data[i] })
			sc.steps = append(sc.steps, step(when, data...))
		}
		scenarios = append(scenarios, sc)
	}

	for _, sc := range scenarios {
		enc, err := proto.MarshalOptions{Deterministic: true}.Marshal(sc.reg)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "scenario %s\nreg %x\n", sc.name, enc)
		v, cleanup, err := prometheus.NewVerifier(sc.reg)
		if err != nil {
			fmt.Fprintf(w, "new %x\nend\n", err.Error())
			cleanup()
			continue
		}
		fmt.Fprintf(w, "new ok\n")
		for _, st := range sc.steps {
			if st.sleep != 0 {
				time.Sleep(st.sleep)
				fmt.Fprintf(w, "sleep %d\n", st.sleep)
				continue
			}
			snap := &prometheus.Snapshot{When: time.Now().Add(st.when), Data: st.data}
			fmt.Fprintf(w, "snap %d %d\n", st.when, len(st.data))
			for _, d := range st.data {
				fmt.Fprintf(w, "data %s %s\n", promMetric(d.Metric), promData(d))
			}
			var verr error
			if msg := promPanic(func() { verr = v.Verify(snap) }); msg != "" {
				fmt.Fprintf(w, "verify panic:%x\n", msg)
			} else if verr != nil {
				fmt.Fprintf(w, "verify %x\n", verr.Error())
			} else {
				fmt.Fprintf(w, "verify ok\n")
			}
		}
		cleanup()
		fmt.Fprintf(w, "end\n")
	}
}
