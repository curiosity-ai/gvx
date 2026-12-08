package main

// Go side of the metric comparison. The C# twins live in
// bench/Gvx.Benchmarks/MetricBench.cs under the same names. Each op runs 1024
// times per iteration so that loop overhead stays small.

import (
	"fmt"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/metric"
	pb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
)

const metricBenchOps = 1024

var (
	metricBenchOnce                                       sync.Once
	metricBenchCounter, metricBenchFields, metricBenchBig *metric.Uint64Metric
	metricBenchDist, metricBenchDistFields                *metric.DistributionMetric
	metricBenchA, metricBenchB, metricBenchBigVals        []*metric.FieldValue
)

func metricBenchSetup() {
	metricBenchOnce.Do(func() {
		metricBenchA = []*metric.FieldValue{{Value: "a0"}, {Value: "a1"}, {Value: "a2"}}
		metricBenchB = []*metric.FieldValue{{Value: "b0"}, {Value: "b1"}}
		for i := 0; i < 60; i++ {
			metricBenchBigVals = append(metricBenchBigVals, &metric.FieldValue{Value: fmt.Sprintf("v%02d", i)})
		}
		fa := metric.NewField("fa", metricBenchA...)
		fb := metric.NewField("fb", metricBenchB...)
		metricBenchCounter = metric.MustCreateNewUint64Metric("/bench/counter", metric.Uint64Metadata{Cumulative: true})
		metricBenchFields = metric.MustCreateNewUint64Metric("/bench/fields", metric.Uint64Metadata{Cumulative: true, Fields: []metric.Field{fa, fb}})
		metricBenchBig = metric.MustCreateNewUint64Metric("/bench/big", metric.Uint64Metadata{Fields: []metric.Field{metric.NewField("big", metricBenchBigVals...)}})
		metricBenchDist = metric.MustCreateNewDistributionMetric("/bench/dist", false, metric.NewExponentialBucketer(20, 10, 1, 2), pb.MetricMetadata_UNITS_NANOSECONDS, "")
		metricBenchDistFields = metric.MustCreateNewDistributionMetric("/bench/dist_fields", false, metric.NewExponentialBucketer(20, 10, 1, 2), pb.MetricMetadata_UNITS_NANOSECONDS, "", fb, fa)
	})
}

func BenchmarkMetric(b *testing.B) {
	metricBenchSetup()
	b.Run("CounterIncrement", func(b *testing.B) {
		for b.Loop() {
			for i := 0; i < metricBenchOps; i++ {
				metricBenchCounter.Increment()
			}
		}
		sink += metricBenchCounter.Value()
	})
	b.Run("CounterIncrementFields", func(b *testing.B) {
		a, f := metricBenchA[2], metricBenchB[1]
		for b.Loop() {
			for i := 0; i < metricBenchOps; i++ {
				metricBenchFields.IncrementBy(3, a, f)
			}
		}
		sink += metricBenchFields.Value(a, f)
	})
	b.Run("CounterIncrementBigField", func(b *testing.B) {
		for b.Loop() {
			for i := 0; i < metricBenchOps; i++ {
				metricBenchBig.Increment(metricBenchBigVals[i%60])
			}
		}
		sink += metricBenchBig.Value(metricBenchBigVals[7])
	})
	b.Run("DistributionAddSample", func(b *testing.B) {
		for b.Loop() {
			for i := 0; i < metricBenchOps; i++ {
				metricBenchDist.AddSample(int64(i * 977))
			}
		}
	})
	b.Run("DistributionAddSampleFields", func(b *testing.B) {
		a, f := metricBenchA[1], metricBenchB[0]
		for b.Loop() {
			for i := 0; i < metricBenchOps; i++ {
				metricBenchDistFields.AddSample(int64(i*977), f, a)
			}
		}
	})
}
