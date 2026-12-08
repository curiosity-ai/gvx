package main

// Go side of the pkg/prometheus benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/PrometheusBench.cs under the same names.

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	pb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/pkg/prometheus"
)

// promBenchSnapshot is PrometheusBench.Snapshot: 20 labeled counters and
// one histogram, exported with a prefix and an extra label.
func promBenchSnapshot() map[*prometheus.Snapshot]prometheus.SnapshotExportOptions {
	counter := &prometheus.Metric{Name: "requests_total", Type: prometheus.TypeCounter, Help: "Total requests."}
	hist := &prometheus.Metric{Name: "latency", Type: prometheus.TypeHistogram, Help: "Latency."}
	s := &prometheus.Snapshot{When: time.Unix(1700000000, 123456789).UTC()}
	for i := 0; i < 20; i++ {
		s.Add(prometheus.LabeledIntData(counter, map[string]string{"code": fmt.Sprint(200 + i), "method": "GET"}, int64(i*1000)))
	}
	s.Add(&prometheus.Data{
		Metric: hist,
		HistogramValue: &prometheus.Histogram{
			Total:                  prometheus.Number{Int: 12345},
			Min:                    prometheus.Number{Int: 1},
			Max:                    prometheus.Number{Int: 999},
			SumOfSquaredDeviations: prometheus.Number{Float: 1.5},
			Buckets: []prometheus.Bucket{
				{UpperBound: prometheus.Number{Int: 0}, Samples: 1},
				{UpperBound: prometheus.Number{Int: 10}, Samples: 5},
				{UpperBound: prometheus.Number{Int: 100}, Samples: 7},
				{UpperBound: prometheus.Number{Float: math.Inf(1)}, Samples: 2},
			},
		},
	})
	return map[*prometheus.Snapshot]prometheus.SnapshotExportOptions{
		s: {ExporterPrefix: "sandbox_", ExtraLabels: map[string]string{"sandbox": "abc"}},
	}
}

// BenchmarkPrometheusWrite writes the snapshot with a ReusableWriter.
func BenchmarkPrometheusWrite(b *testing.B) {
	snaps := promBenchSnapshot()
	var rw prometheus.ReusableWriter[*strings.Builder]
	var out strings.Builder
	for b.Loop() {
		out.Reset()
		if _, err := rw.Write(&out, prometheus.ExportOptions{}, snaps); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPrometheusVerify verifies a snapshot of 20 increasing counters.
func BenchmarkPrometheusVerify(b *testing.B) {
	var codes []string
	for i := 0; i < 20; i++ {
		codes = append(codes, fmt.Sprint(200+i))
	}
	reg := &pb.MetricRegistration{Metrics: []*pb.MetricMetadata{{
		Name: "/requests", PrometheusName: "requests_total", Description: "Total requests.", Cumulative: true,
		Type:   pb.MetricMetadata_TYPE_UINT64,
		Fields: []*pb.MetricMetadata_Field{{FieldName: "code", AllowedValues: codes}},
	}}}
	v, cleanup, err := prometheus.NewVerifier(reg)
	if err != nil {
		b.Fatal(err)
	}
	defer cleanup()
	metric := &prometheus.Metric{Name: "requests_total", Type: prometheus.TypeCounter, Help: "Total requests."}
	labels := make([]map[string]string, len(codes))
	for i, c := range codes {
		labels[i] = map[string]string{"code": c}
	}
	n := int64(0)
	for b.Loop() {
		n++
		s := &prometheus.Snapshot{When: time.Now()}
		for i := range codes {
			s.Add(prometheus.LabeledIntData(metric, labels[i], n*int64(i+1)))
		}
		if err := v.Verify(s); err != nil {
			b.Fatal(err)
		}
	}
}
