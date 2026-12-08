package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"z.gfire.dev/gvx/pkg/eventchannel"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/metric"
	pb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/pkg/prometheus"
)

// The metric fixture. tests/Gvx.Tests/MetricGoldenTests.cs builds the same
// metrics; the registration golden proves the two definitions agree.
var (
	metricFA  = []*metric.FieldValue{{Value: "a0"}, {Value: "a1"}, {Value: "a2"}}
	metricFB  = []*metric.FieldValue{{Value: "b0"}, {Value: "b1"}}
	metricBig = func() []*metric.FieldValue {
		v := make([]*metric.FieldValue, 60)
		for i := range v {
			v[i] = &metric.FieldValue{Value: fmt.Sprintf("v%02d", i)}
		}
		return v
	}()
	metricCustomBase uint64
)

// metricCapture records eventchannel messages.
type metricCapture struct {
	mu   sync.Mutex
	msgs []proto.Message
}

func (c *metricCapture) Emit(msg proto.Message) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, proto.Clone(msg))
	return false, nil
}

func (c *metricCapture) Close() error { return nil }

func (c *metricCapture) take() []proto.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.msgs
	c.msgs = nil
	return m
}

// metricLogCapture records formatted log lines.
type metricLogCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *metricLogCapture) Emit(depth int, level log.Level, timestamp time.Time, format string, v ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, fmt.Sprintf("%d %s", level, fmt.Sprintf(format, v...)))
}

func (c *metricLogCapture) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lines
	c.lines = nil
	return l
}

func metricOracle(name string) bool { return strings.HasPrefix(name, "/oracle/") }

// TestGoldenMetric writes the metric golden data when GVX_GOLDEN_METRIC names
// a directory (see goldenMetric). It runs in a fresh process, so the global
// metric set holds only init-time metrics plus the fixture.
func TestGoldenMetric(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_METRIC")
	if dir == "" {
		t.Skip("GVX_GOLDEN_METRIC not set")
	}
	var lines []string
	out := func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	catchErr := func(f func() error) string {
		var s string
		func() {
			defer func() {
				if r := recover(); r != nil {
					s = fmt.Sprintf("panic %v", r)
				}
			}()
			if err := f(); err != nil {
				s = "err " + err.Error()
			} else {
				s = "ok"
			}
		}()
		return s
	}

	// Registration errors.
	for _, name := range []string{"/oracle/ok_name", "no_slash", "/", "/a//b", "/a/", "/a-b", "/a/b_c9", "/é", "/oracle/ok_name"} {
		out("name %s %s", hex.EncodeToString([]byte(name)), catchErr(func() error {
			_, err := metric.NewUint64Metric(name, metric.Uint64Metadata{})
			return err
		}))
	}
	out("nofield %s", catchErr(func() error {
		_, err := metric.NewUint64Metric("/oracle/err_nofield", metric.Uint64Metadata{Fields: []metric.Field{metric.NewField("f")}})
		return err
	}))
	many := func(n int) []*metric.FieldValue {
		v := make([]*metric.FieldValue, n)
		for i := range v {
			v[i] = &metric.FieldValue{Value: fmt.Sprint(i)}
		}
		return v
	}
	out("toomany %s", catchErr(func() error {
		_, err := metric.NewUint64Metric("/oracle/err_toomany", metric.Uint64Metadata{Fields: []metric.Field{
			metric.NewField("x", many(2000)...), metric.NewField("y", many(2000)...), metric.NewField("z", many(2000)...)}})
		return err
	}))
	out("toomanydist %s", catchErr(func() error {
		_, err := metric.NewDistributionMetric("/oracle/err_toomanydist", false, metric.NewExponentialBucketer(3, 1, 0, 2), pb.MetricMetadata_UNITS_NONE, "",
			metric.NewField("x", many(70000)...), metric.NewField("y", many(70000)...))
		return err
	}))
	out("dupvalue %s", catchErr(func() error {
		metric.NewField("dup", &metric.FieldValue{Value: "x"}, &metric.FieldValue{Value: "y"}, &metric.FieldValue{Value: "x"})
		return nil
	}))
	out("dupdist %s", catchErr(func() error {
		_, err := metric.NewDistributionMetric("/oracle/ok_name", false, metric.NewExponentialBucketer(3, 1, 0, 2), pb.MetricMetadata_UNITS_NONE, "")
		return err
	}))
	out("baddistname %s", catchErr(func() error {
		_, err := metric.NewDistributionMetric("bad", false, metric.NewExponentialBucketer(3, 1, 0, 2), pb.MetricMetadata_UNITS_NONE, "")
		return err
	}))
	out("notinit %s", catchErr(func() error {
		_, err := metric.GetMetricRegistration()
		return err
	}))
	out("notinitsnap %s", catchErr(func() error {
		_, err := metric.GetSnapshot(metric.SnapshotOptions{})
		return err
	}))

	// The fixture.
	fa := metric.NewField("fa", metricFA...)
	fb := metric.NewField("fb", metricFB...)
	big := metric.NewField("big", metricBig...)
	counter := metric.MustCreateNewUint64Metric("/oracle/counter", metric.Uint64Metadata{Cumulative: true, Sync: true, Description: "A counter."})
	gauge := metric.MustCreateNewUint64Metric("/oracle/gauge", metric.Uint64Metadata{Unit: pb.MetricMetadata_UNITS_NANOSECONDS, Description: "A gauge with \"quotes\" <and> 'odd' chars\té."})
	fields := metric.MustCreateNewUint64Metric("/oracle/fields", metric.Uint64Metadata{Cumulative: true, Description: "Two fields.", Fields: []metric.Field{fa, fb}})
	bigm := metric.MustCreateNewUint64Metric("/oracle/big", metric.Uint64Metadata{Unit: 7, Description: "Many values.", Fields: []metric.Field{big}})
	metric.MustRegisterCustomUint64Metric("/oracle/custom", metric.Uint64Metadata{Cumulative: true, Description: "Custom.", Fields: []metric.Field{fa}},
		func(fv ...*metric.FieldValue) uint64 {
			for i, v := range metricFA {
				if v == fv[0] {
					return metricCustomBase * uint64(i)
				}
			}
			panic("bad field")
		})
	metric.MustRegisterCustomUint64Metric("/oracle/custom_scalar", metric.Uint64Metadata{Description: "Custom scalar."},
		func(fv ...*metric.FieldValue) uint64 { return metricCustomBase * 3 })
	dist := metric.MustCreateNewDistributionMetric("/oracle/dist", true, metric.NewExponentialBucketer(10, 5, 2.0, 1.5), pb.MetricMetadata_UNITS_NANOSECONDS, "Distribution.")
	distFields := metric.MustCreateNewDistributionMetric("/oracle/dist_fields", false, metric.NewDurationBucketer(8, time.Millisecond, time.Second), pb.MetricMetadata_UNITS_NONE, "Distribution with fields.", fb, fa)
	timer := metric.MustCreateNewTimerMetric("/oracle/timer", metric.NewExponentialBucketer(5, 100, 0, 2), "Timer.", fa)

	capture := &metricCapture{}
	eventchannel.AddEmitter(capture)
	logs := &metricLogCapture{}
	log.SetTarget(logs)
	log.SetLevel(log.Debug)

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		rel := func() int64 { return time.Since(start).Nanoseconds() }
		out("stagebase %d", start.UnixNano())
		metric.StartStage(metric.InitRestoreConfig)
		time.Sleep(1500 * time.Millisecond)
		out("stage start exec_config %d", rel())
		endExec := metric.StartStage(metric.InitExecConfig)
		time.Sleep(250 * time.Microsecond)
		out("stage end exec_config %d", rel())
		endExec()
		endExec()
		time.Sleep(time.Second)

		out("init %s", catchErr(metric.Initialize))
		out("init2 %s", catchErr(metric.Initialize))
		out("disable %s", catchErr(metric.Disable))
		out("lateregister %s", catchErr(func() error {
			_, err := metric.NewUint64Metric("/oracle/late", metric.Uint64Metadata{})
			return err
		}))
		out("latedist %s", catchErr(func() error {
			_, err := metric.NewDistributionMetric("/oracle/late", false, metric.NewExponentialBucketer(3, 1, 0, 2), pb.MetricMetadata_UNITS_NONE, "")
			return err
		}))
		for _, m := range capture.take() {
			reg := m.(*pb.MetricRegistration)
			var names []string
			byName := map[string]*pb.MetricMetadata{}
			for _, md := range reg.Metrics {
				byName[md.Name] = md
				names = append(names, md.Name)
			}
			sort.Strings(names)
			for _, n := range names {
				if metricOracle(n) || n == "/weirdness" || n == "/suspicious_operations" || n == "/sentry_entry_point" {
					b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(byName[n])
					out("reg %s %s", n, hex.EncodeToString(b))
				}
			}
			out("regstages %s", strings.Join(reg.Stages, ","))
		}

		r := rand.New(rand.NewPCG(9, 10))
		pick := func(vals []*metric.FieldValue) (int, *metric.FieldValue) {
			i := r.IntN(len(vals))
			return i, vals[i]
		}
		samples := []int64{-5, -1, 0, 1, 4, 5, 6, 100, 1 << 40, math.MaxInt64, math.MinInt64}
		for round := 0; round < 6; round++ {
			if round == 2 {
				metric.StartStage(metric.InitRestore)
				time.Sleep(3 * time.Second)
				metric.StartStage(metric.InitCreateProcess)
				time.Sleep(7 * time.Millisecond)
				metric.StartStage(metric.InitTaskStart)()
				out("stage marks %d", rel())
			}
			if round == 4 {
				// No changes: nothing is emitted.
			} else {
				metricCustomBase = uint64(round * 7)
				out("custombase %d", metricCustomBase)
				for op := 0; op < 25; op++ {
					switch k := r.IntN(9); k {
					case 0:
						counter.Increment()
						out("op counter inc")
					case 1:
						v := r.Uint64() >> r.IntN(64)
						gauge.Set(v)
						out("op gauge set %d", v)
					case 2:
						i, a := pick(metricFA)
						j, b := pick(metricFB)
						if r.IntN(3) == 0 {
							fields.Decrement(a, b)
							out("op fields dec %d %d", i, j)
						} else {
							v := uint64(r.IntN(1000))
							fields.IncrementBy(v, a, b)
							out("op fields incby %d %d %d", v, i, j)
						}
					case 3:
						i, v := pick(metricBig)
						bigm.Increment(v)
						out("op big inc %d", i)
					case 4, 5:
						s := samples[r.IntN(len(samples))]
						if r.IntN(2) == 0 {
							s = int64(r.IntN(200)) - 10
						}
						dist.AddSample(s)
						out("op dist add %d", s)
					case 6, 7:
						s := samples[r.IntN(len(samples))]
						if r.IntN(2) == 0 {
							s = int64(r.Uint64() >> r.IntN(64))
						}
						i, b := pick(metricFB)
						j, a := pick(metricFA)
						distFields.AddSample(s, b, a)
						out("op distf add %d %d %d", s, i, j)
					default:
						s := int64(r.IntN(5000))
						i, a := pick(metricFA)
						timer.AddSample(s, a)
						out("op timer add %d %d", s, i)
					}
				}
			}
			logs.take()
			out("emit")
			metric.EmitMetricUpdate()
			for _, m := range capture.take() {
				u := m.(*pb.MetricUpdate)
				var keep []*pb.MetricValue
				for _, v := range u.Metrics {
					if metricOracle(v.Name) {
						keep = append(keep, v)
					}
				}
				// With debug logging on, Go sorts by name with an unstable sort before
				// emitting, so order within a name varies; sort by fields too.
				key := func(v *pb.MetricValue) string { return v.Name + "\x00" + strings.Join(v.FieldValues, "\x00") }
				sort.SliceStable(keep, func(i, j int) bool { return key(keep[i]) < key(keep[j]) })
				u.Metrics = keep
				b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(u)
				out("update %s", hex.EncodeToString(b))
			}
			var ll []string
			for _, l := range logs.take() {
				if strings.Contains(l, "/oracle/") || strings.Contains(l, "Stage ") || strings.Contains(l, "Emitting") {
					ll = append(ll, l)
				}
			}
			sort.Strings(ll)
			for _, l := range ll {
				out("log %s", hex.EncodeToString([]byte(l)))
			}
			for _, filter := range []bool{false, true} {
				opts := metric.SnapshotOptions{}
				if filter {
					opts.Filter = func(m *prometheus.Metric) bool { return m.Type == prometheus.TypeHistogram }
				}
				snap, err := metric.GetSnapshot(opts)
				if err != nil {
					t.Fatal(err)
				}
				var sl []string
				for _, d := range snap.Data {
					if !strings.HasPrefix(d.Metric.Name, "oracle_") {
						continue
					}
					sl = append(sl, metricSnapLine(d))
				}
				sort.Strings(sl)
				for _, l := range sl {
					out("snap %v %s", filter, l)
				}
			}
		}
	})
	if err := os.WriteFile(filepath.Join(dir, "trace.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := metricProfilingGolden(dir, counter, gauge, fields); err != nil {
		t.Fatal(err)
	}
}

func metricLabels(m map[string]string) string {
	if m == nil {
		return "nil"
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var parts []string
	for _, k := range ks {
		parts = append(parts, k+"="+m[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func metricNumber(n prometheus.Number) string {
	if n.Float != 0 {
		return fmt.Sprintf("f%x", math.Float64bits(n.Float))
	}
	return fmt.Sprintf("i%d", n.Int)
}

// metricSnapLine renders one prometheus.Data:
//
//	<name> <type> <help hex> <labels> int <v>
//	<name> <type> <help hex> <labels> hist <total> <ssd> <min> <max> <samples:upper,...>
func metricSnapLine(d *prometheus.Data) string {
	head := fmt.Sprintf("%s %d %s %s", d.Metric.Name, d.Metric.Type, hex.EncodeToString([]byte(d.Metric.Help)), metricLabels(d.Labels))
	if h := d.HistogramValue; h != nil {
		var bs []string
		for _, b := range h.Buckets {
			bs = append(bs, fmt.Sprintf("%d:%s", b.Samples, metricNumber(b.UpperBound)))
		}
		return fmt.Sprintf("%s hist %s %s %s %s %s", head, metricNumber(h.Total), metricNumber(h.SumOfSquaredDeviations), metricNumber(h.Min), metricNumber(h.Max), strings.Join(bs, ","))
	}
	return fmt.Sprintf("%s int %s", head, metricNumber(*d.Number))
}

// metricSink is a ProfilingMetricsWriter that keeps everything in memory.
type metricSink struct {
	mu     sync.Mutex
	b      strings.Builder
	closed chan struct{}
}

func (s *metricSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *metricSink) WriteString(p string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.WriteString(p)
}

func (s *metricSink) Truncate(int64) error { return nil }

func (s *metricSink) Close() error {
	close(s.closed)
	return nil
}

// metricProfilingGolden runs the real profiling collector for a few
// milliseconds, in plain and lossy modes, and records the output.
// Timestamps and values vary; tests check headers exactly and the rest by
// structure and checksums.
//
// profile.txt:
//
//	out <lossy> <hex>                  full output
//	err <metrics> <error>              StartProfilingMetrics errors
//	statslog <json hex> <I|W> <hex>    CollectionStats.Log output, or "panic <msg>"
//	stats <input hex> <json|err>       ParseCollectionStats then WriteTo
//	int <v> <WriteInteger>             hex <v> <WriteHex>
func metricProfilingGolden(dir string, counter, gauge, fields *metric.Uint64Metric) error {
	var lines []string
	out := func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	counter.IncrementBy(5)
	gauge.Set(1 << 62)
	fields.Increment(metricFA[2], metricFB[1])
	for _, lossy := range []bool{false, true} {
		sink := &metricSink{closed: make(chan struct{})}
		err := metric.StartProfilingMetrics(metric.ProfilingMetricsOptions[*metricSink]{
			Sink: sink, Lossy: lossy, Metrics: "/oracle/counter, /oracle/fields,/oracle/gauge", Rate: time.Millisecond,
		})
		if err != nil {
			return err
		}
		time.Sleep(20 * time.Millisecond)
		metric.StopProfilingMetrics()
		<-sink.closed
		for _, l := range metricSkeleton(sink.b.String(), lossy) {
			out("out %v %s", lossy, hex.EncodeToString([]byte(l)))
		}
	}
	for _, ms := range []string{"", "/oracle/nope", "/oracle/dist", "/oracle/counter,"} {
		err := metric.StartProfilingMetrics(metric.ProfilingMetricsOptions[*metricSink]{Sink: &metricSink{}, Metrics: ms, Rate: time.Millisecond})
		out("err %s %v", hex.EncodeToString([]byte(ms)), err)
	}
	r := rand.New(rand.NewPCG(11, 12))
	statsCases := []metric.CollectionStats{
		{CollectionRateNanos: 1000000, CheapStartNanos: 5, CheapLastCollectionNanos: 1000000005, TotalSnapshots: 1001, TotalSleepTimingErrorNanos: 3000, TotalCollectionTimingErrorNanos: 9000},
		{CollectionRateNanos: 1000000, CheapStartNanos: 0, CheapLastCollectionNanos: 1000000000, TotalSnapshots: 500, TotalSleepTimingErrorNanos: 300000000, TotalCollectionTimingErrorNanos: 900000000, NumBackoffSleeps: 3, TotalBackoffSleepNanos: 100000000},
		{CollectionRateNanos: 1000000, CheapStartNanos: 0, CheapLastCollectionNanos: 1000000000, TotalSnapshots: 1000, NumBackoffSleeps: 2, TotalBackoffSleepNanos: 1000},
		{CollectionRateNanos: 0, TotalSnapshots: 3},
		{CollectionRateNanos: 7, TotalSnapshots: 0},
		{CollectionRateNanos: 1000, CheapStartNanos: 10, CheapLastCollectionNanos: 5, TotalSnapshots: 2, NumBackoffSleeps: 1, TotalBackoffSleepNanos: 1},
	}
	for i := 0; i < 30; i++ {
		rate := uint64(1 + r.IntN(5000000))
		statsCases = append(statsCases, metric.CollectionStats{
			CollectionRateNanos: rate, CheapStartNanos: uint64(r.IntN(1e9)), CheapLastCollectionNanos: uint64(1e9 + r.IntN(1e10)),
			TotalSnapshots: uint64(1 + r.IntN(20000)), TotalSleepTimingErrorNanos: uint64(r.IntN(1e9)), TotalCollectionTimingErrorNanos: uint64(r.IntN(1e9)),
			NumBackoffSleeps: uint64(r.IntN(3)), TotalBackoffSleepNanos: uint64(r.IntN(1e9)),
		})
	}
	for i := range statsCases {
		s := &statsCases[i]
		js, _ := json.Marshal(s)
		var ll []string
		func() {
			defer func() {
				if p := recover(); p != nil {
					ll = append(ll, fmt.Sprintf("panic %v", p))
				}
			}()
			s.Log(func(f string, v ...any) { ll = append(ll, "I "+hex.EncodeToString([]byte(fmt.Sprintf(f, v...)))) },
				func(f string, v ...any) { ll = append(ll, "W "+hex.EncodeToString([]byte(fmt.Sprintf(f, v...)))) })
		}()
		for _, l := range ll {
			out("statslog %s %s", hex.EncodeToString(js), l)
		}
	}
	for _, in := range []string{
		`STATS	{"collection_rate_nanos":1,"total_snapshots":2}`,
		`{"COLLECTION_RATE_NANOS":3,"unknown":"x","num_backoff_sleeps":18446744073709551615}`,
		`{}`, `null`, `{"total_snapshots":-1}`, `{"total_snapshots":"1"}`, `nope`, `{"cheap_start_nanos":null}`,
	} {
		st, err := metric.ParseCollectionStats(in)
		if err != nil {
			out("stats %s err", hex.EncodeToString([]byte(in)))
			continue
		}
		var sb strings.Builder
		st.WriteTo(&sb)
		out("stats %s %s", hex.EncodeToString([]byte(in)), sb.String())
	}
	for _, v := range []int64{0, 1, -1, 9, 10, 99, 100, 12345, -98765, math.MaxInt64, math.MinInt64 + 1, math.MinInt64} {
		var sb strings.Builder
		func() {
			defer func() {
				if p := recover(); p != nil {
					sb.Reset()
					sb.WriteString("panic")
				}
			}()
			prometheus.WriteInteger(&sb, v)
		}()
		out("int %d %s", v, sb.String())
	}
	for _, v := range []uint64{0, 1, 15, 16, 255, 0xabcdef, 1<<60 - 1, 1 << 60, math.MaxUint64} {
		var sb strings.Builder
		func() {
			defer func() {
				if p := recover(); p != nil {
					sb.Reset()
					sb.WriteString("panic")
				}
			}()
			prometheus.WriteHex(&sb, v)
		}()
		out("hex %d %s", v, sb.String())
	}
	return os.WriteFile(filepath.Join(dir, "profile.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// metricSkeleton reduces profiling output to its run-independent parts: one
// entry per output line, with the START_TIME value, the time column, the
// checksums of those lines, the STATS values, and the final ADLER32 replaced
// by markers. Consecutive data rows with equal values collapse into one.
func metricSkeleton(text string, lossy bool) []string {
	const prefix = "GVISOR_METRICS\t"
	var outl []string
	for _, l := range strings.Split(text, "\n") {
		body := l
		if lossy && strings.HasPrefix(l, prefix) {
			body = l[len(prefix):]
		}
		s := l
		switch {
		case strings.HasPrefix(body, "START_TIME\t"):
			s = "START_TIME"
		case strings.HasPrefix(body, "STATS\t"):
			js := strings.TrimPrefix(body, "STATS\t")
			if lossy {
				js = js[:strings.LastIndexByte(js, '\t')]
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(js), &m); err != nil {
				s = "STATS bad"
				break
			}
			var ks []string
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			s = "STATS " + strings.Join(ks, ",")
		case strings.HasPrefix(body, "ADLER32\t"):
			s = "ADLER32"
		case len(body) > 0 && body[0] >= '0' && body[0] <= '9':
			row := body[strings.IndexByte(body, '\t')+1:]
			if lossy {
				row = row[:strings.LastIndexByte(row, '\t')]
			}
			s = "ROW\t" + row
		}
		if len(outl) > 0 && strings.HasPrefix(s, "ROW\t") && outl[len(outl)-1] == s {
			continue
		}
		outl = append(outl, s)
	}
	return outl
}
