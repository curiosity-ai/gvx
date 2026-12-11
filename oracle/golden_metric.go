package main

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/metric"
)

func init() { registerGolden("metric", goldenMetric) }

// goldenMetric writes bucketer vectors, then runs TestGoldenMetric
// (metric_golden_test.go) in a fresh process for the global metric set:
// registration, updates, emitted protos, debug logs, snapshots, and
// profiling output. Its stage timings come from a testing/synctest clock.
func goldenMetric(dir string) error {
	if err := createText(filepath.Join(dir, "bucketers.txt"), metricBucketerVectors); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenMetric$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_METRIC="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// metricBucketerVectors writes:
//
//	b <n> <width> <scale bits> <growth bits> <lower bounds,...>|panic <msg>
//	i <sample> <bucket index>                for the preceding bucketer
//	d <n> <min ns> <max ns> <lower bounds,...>|panic <msg>
//	m <log|exp|pow> <x bits> [<y bits>] <result bits>   math functions the bucketers use
func metricBucketerVectors(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(31, 32))
	b64 := math.Float64bits
	special := []float64{0, math.Copysign(0, -1), 1, -1, 0.5, 2, math.Sqrt2 / 2, math.Sqrt2, math.Inf(1), math.Inf(-1), math.NaN(), 709.78, 709.79, -745, -746, -708.5, 1e-310, 5e-324, math.MaxFloat64, 0.1, 1.5, 3}
	for i := 0; i < 400; i++ {
		special = append(special, (r.Float64()-0.5)*float64(int(1)<<r.IntN(12)))
	}
	for _, x := range special {
		fmt.Fprintf(w, "m log %x %x\n", b64(x), b64(math.Log(x)))
		fmt.Fprintf(w, "m exp %x %x\n", b64(x), b64(math.Exp(x)))
	}
	for i := 0; i < 600; i++ {
		x := special[r.IntN(len(special))]
		y := special[r.IntN(len(special))]
		if i%2 == 0 {
			x, y = 1+r.Float64()*3, float64(r.IntN(100))+r.Float64()*float64(r.IntN(2))
		}
		fmt.Fprintf(w, "m pow %x %x %x\n", b64(x), b64(y), b64(math.Pow(x, y)))
	}
	bounds := func(b metric.Bucketer) string {
		var s []string
		for i := 0; i <= b.NumFiniteBuckets(); i++ {
			s = append(s, fmt.Sprint(b.LowerBound(i)))
		}
		return strings.Join(s, ",")
	}
	try := func(f func() string) (s string) {
		defer func() {
			if p := recover(); p != nil {
				s = fmt.Sprintf("panic %v", p)
			}
		}()
		return f()
	}
	type cfg struct {
		n           int
		width       uint64
		scale, grow float64
	}
	cfgs := []cfg{
		{10, 5, 2, 1.5}, {5, 100, 0, 2}, {1, 1, 0, 1}, {100, 1, 1, 1.1}, {0, 1, 1, 1}, {101, 1, 1, 1},
		{3, 1, -1, 1}, {3, 1, 1, math.NaN()}, {3, 1, math.NaN(), 1}, {50, 1 << 40, 1e10, 3}, {30, 0, 1, 10},
		{100, 1000, 1000, 1.7}, {20, 7, 0.5, 0.5}, {64, 1, 1, 2}, {70, 1, 1, 2}, {10, 0, 0, 0}, {4, 3, 2.5, math.Inf(1)},
	}
	for i := 0; i < 60; i++ {
		cfgs = append(cfgs, cfg{1 + r.IntN(100), uint64(r.IntN(10000)), r.Float64() * 1000, 1 + r.Float64()*2})
	}
	for _, c := range cfgs {
		var b *metric.ExponentialBucketer
		res := try(func() string {
			b = metric.NewExponentialBucketer(c.n, c.width, c.scale, c.grow)
			return bounds(b)
		})
		fmt.Fprintf(w, "b %d %d %x %x %s\n", c.n, c.width, math.Float64bits(c.scale), math.Float64bits(c.grow), res)
		if b == nil {
			continue
		}
		top := b.LowerBound(b.NumFiniteBuckets())
		samples := []int64{-1, 0, 1, top - 1, top, top + 1, math.MaxInt64, math.MinInt64}
		for k := 0; k <= b.NumFiniteBuckets(); k++ {
			lb := b.LowerBound(k)
			samples = append(samples, lb-1, lb, lb+1)
		}
		for k := 0; k < 20; k++ {
			if top > 0 && top < 1<<61 {
				samples = append(samples, r.Int64N(top+top/2+1))
			}
		}
		for _, s := range samples {
			fmt.Fprintf(w, "i %d %d\n", s, b.BucketIndex(s))
		}
	}
	type dcfg struct {
		n        int
		min, max time.Duration
	}
	dcfgs := []dcfg{{8, time.Millisecond, time.Second}, {3, 1, 2}, {2, 1, 2}, {4, time.Microsecond, time.Minute}, {20, 10 * time.Microsecond, 100 * time.Second}, {5, 3, 1000}}
	for i := 0; i < 40; i++ {
		mn := time.Duration(1 + r.IntN(1e6))
		dcfgs = append(dcfgs, dcfg{4 + r.IntN(60), mn, mn * time.Duration(100+r.IntN(1e6))})
	}
	for _, c := range dcfgs {
		res := try(func() string { return bounds(metric.NewDurationBucketer(c.n, c.min, c.max)) })
		fmt.Fprintf(w, "d %d %d %d %s\n", c.n, c.min, c.max, res)
	}
}
