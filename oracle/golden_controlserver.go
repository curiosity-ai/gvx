package main

// Golden data for pkg/control/server and the metrics.go, state.go, and
// usage.go parts of pkg/sentry/control/controlapi.
//
// server.txt records CreateSocket errors and RPCs to a real control server
// created on a path longer than UNIX_PATH_MAX, through a recording relay.
// types.txt holds the encoding/json form of controlapi values; filter.txt
// replays MetricsExportOpts.FilterFunc and Verify.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/control/server"
	pb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/pkg/prometheus"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/fscheckpoint"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

func init() {
	registerGolden("controlserver", goldenControlserver)
}

// controlserverEcho is the stand-in receiver registered on the server.
type controlserverEcho struct{}

func (*controlserverEcho) Echo(arg *string, res *string) error {
	if *arg == "fail" {
		return errors.New("echo failed")
	}
	*res = *arg + "!"
	return nil
}

func (*controlserverEcho) Count(arg *[]int, res *int) error {
	*res = len(*arg)
	return nil
}

func goldenControlserver(dir string) error {
	if err := controlserverRPCs(filepath.Join(dir, "server.txt")); err != nil {
		return err
	}
	if err := controlserverTypes(filepath.Join(dir, "types.txt")); err != nil {
		return err
	}
	return controlserverFilter(filepath.Join(dir, "filter.txt"))
}

// controlserverRPCs writes:
//
//	createsocket <hex addr> <error>
//	call <method> <request> <reply> <client error>
//	reset
//	register
func controlserverRPCs(path string) error {
	tmp, err := os.MkdirTemp("", "gvx-controlserver")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	long := filepath.Join(tmp, strings.Repeat("d", 100))
	if err := os.Mkdir(long, 0o755); err != nil {
		return err
	}
	sockPath := filepath.Join(long, "control.sock")
	srv, err := server.Create(sockPath)
	if err != nil {
		return err
	}
	srv.Register(&controlserverEcho{})
	srv.StartServing()

	conn, err := unet.Connect(fmt.Sprintf("/proc/self/fd/%d/control.sock", controlserverDirFD(long)), false)
	if err != nil {
		return err
	}
	cA, cB, err := unet.SocketPair(false)
	if err != nil {
		return err
	}
	up, down := &urpcRelay{}, &urpcRelay{}
	go up.run(cB, conn)
	go down.run(conn, cB)
	c := urpc.NewClient(cA)

	return createText(path, func(w *bufio.Writer) {
		for _, addr := range []string{
			"/nonexistent-gvx-dir/" + strings.Repeat("s", 120),
			"/tmp/" + strings.Repeat("n", 120),
		} {
			_, err := server.CreateSocket(addr)
			fmt.Fprintf(w, "createsocket %s %s\n", urpcHex([]byte(addr)), urpcErr(err))
		}
		call := func(method string, arg, res any) {
			err := c.Call(method, arg, res)
			req, _ := up.take()
			rep, _ := down.take()
			fmt.Fprintf(w, "call %s %s %s %s\n", method, urpcHex(req), urpcHex(rep), urpcErr(err))
		}
		for _, s := range []string{"hi", "fail", ""} {
			a, r := s, ""
			call("controlserverEcho.Echo", &a, &r)
		}
		n := 0
		call("controlserverEcho.Count", &[]int{1, 2, 3}, &n)
		srv.ResetServer()
		fmt.Fprintf(w, "reset\n")
		a, r := "hi", ""
		// Existing connections keep the old server until it stops, so the
		// reply comes from a fresh connection.
		c.Close()
		conn2, err := unet.Connect(fmt.Sprintf("/proc/self/fd/%d/control.sock", controlserverDirFD(long)), false)
		if err != nil {
			panic(err)
		}
		dA, dB, err := unet.SocketPair(false)
		if err != nil {
			panic(err)
		}
		go up.run(dB, conn2)
		go down.run(conn2, dB)
		c = urpc.NewClient(dA)
		call("controlserverEcho.Echo", &a, &r)
		srv.Register(&controlserverEcho{})
		fmt.Fprintf(w, "register\n")
		call("controlserverEcho.Echo", &a, &r)
		c.Close()
		srv.Stop(time.Second)
	})
}

var controlserverDirFDs = map[string]int{}

// controlserverDirFD opens dir once and returns its descriptor, so the
// socket path stays under UNIX_PATH_MAX.
func controlserverDirFD(dir string) int {
	if fd, ok := controlserverDirFDs[dir]; ok {
		return fd
	}
	f, err := os.Open(dir)
	if err != nil {
		panic(err)
	}
	controlserverDirFDs[dir] = int(f.Fd())
	controlserverKeep = append(controlserverKeep, f)
	return int(f.Fd())
}

var controlserverKeep []*os.File

// controlserverTypes writes "<type> <hex JSON>" lines.
func controlserverTypes(path string) error {
	gt := true
	gf := false
	when := time.Date(2026, 12, 8, 11, 18, 3, 120000000, time.UTC)
	m1 := &prometheus.Metric{Name: "gvisor_fs_opens", Type: prometheus.TypeCounter, Help: "Number of \"opens\" <x>."}
	m2 := &prometheus.Metric{Name: "gvisor_latency", Type: prometheus.TypeHistogram}
	ni := prometheus.NewInt(42)
	nf := prometheus.NewFloat(0.000123)
	snap := &prometheus.Snapshot{
		When: when,
		Data: []*prometheus.Data{
			{Metric: m1, Number: ni, Labels: map[string]string{"z": "1", "a": "2"}},
			{Metric: m1, Number: nf, ExternalLabels: map[string]string{"pod": "p"}},
			{Metric: m2, HistogramValue: &prometheus.Histogram{
				Total: *prometheus.NewInt(10), Min: *prometheus.NewInt(1), Max: *prometheus.NewFloat(1.5e22),
				SumOfSquaredDeviations: *prometheus.NewFloat(2.5),
				Buckets:                []prometheus.Bucket{{UpperBound: *prometheus.NewInt(0), Samples: 0}, {UpperBound: *prometheus.NewFloat(1e-7), Samples: 3}},
			}},
		},
	}
	reg := &pb.MetricRegistration{
		Metrics: []*pb.MetricMetadata{
			{Name: "/fs/opens", PrometheusName: "fs_opens", Description: "opens", Cumulative: true, Type: pb.MetricMetadata_TYPE_UINT64,
				Units: pb.MetricMetadata_UNITS_NANOSECONDS, Fields: []*pb.MetricMetadata_Field{{FieldName: "kind", AllowedValues: []string{"a", "b"}}},
				DistributionBucketLowerBounds: []int64{0, 10, -5}},
			{Name: "/x", Sync: true},
			{},
		},
		Stages: []string{"boot", "restore"},
	}
	values := []struct {
		kind string
		v    any
	}{
		{"SaveOpts", &controlapi.SaveOpts{}},
		{"SaveOpts", &controlapi.SaveOpts{
			Key: []byte("k\x00ey\xff"), Metadata: map[string]string{"z": "last", "a": "<first>", "m": ""},
			AppMFExcludeCommittedZeroPages: true, HavePagesFile: true, Resume: true,
			ExecOpts:           controlapi.SaveRestoreExecOpts{Argv: "/bin/save --x", Timeout: controlapi.DefaultSaveRestoreExecTimeout, ContainerID: "c1"},
			UseCheckpointGofer: true, CudaCheckpointPath: "/usr/bin/cuda-checkpoint", CudaCheckpointSequential: true,
			SplitFSCheckpointPaths: []fscheckpoint.Bundle{{Prefix: "fs/", Paths: []checkpoint.ResourceID{{ContainerName: "c1", Path: "/data"}}}, {Prefix: ""}},
			RunscVersion:           "release-1", ValidateMetadata: true, GraphEngine: &gt,
		}},
		{"SaveOpts", &controlapi.SaveOpts{Key: []byte{}, Metadata: map[string]string{}, GraphEngine: &gf}},
		{"MemoryUsageOpts", &controlapi.MemoryUsageOpts{Full: true}},
		{"MemoryUsage", &controlapi.MemoryUsage{Unknown: 1, System: 2, Anonymous: 3, PageCache: 4, Mapped: 5, Tmpfs: 6, Ramdiskfs: 7, Total: 1<<64 - 1}},
		{"MemoryUsageFileOpts", &controlapi.MemoryUsageFileOpts{Version: 1}},
		{"MemoryUsageFile", &controlapi.MemoryUsageFile{}},
		{"MetricsExportOpts", &controlapi.MetricsExportOpts{OnlyMetrics: "^gvisor_(fs|net)_"}},
		{"MetricsExportData", &controlapi.MetricsExportData{}},
		{"MetricsExportData", &controlapi.MetricsExportData{Snapshot: snap}},
		{"MetricsExportData", &controlapi.MetricsExportData{Snapshot: &prometheus.Snapshot{When: time.Date(1999, 1, 2, 3, 4, 5, 0, time.FixedZone("", -7*3600))}}},
		{"MetricsRegistrationResponse", &controlapi.MetricsRegistrationResponse{}},
		{"MetricsRegistrationResponse", &controlapi.MetricsRegistrationResponse{RegisteredMetrics: reg}},
	}
	return createText(path, func(w *bufio.Writer) {
		for _, v := range values {
			fmt.Fprintf(w, "%s %s\n", v.kind, urpcHex(mustJSON(v.v)))
		}
		fmt.Fprintf(w, "const %d\n", int64(controlapi.DefaultSaveRestoreExecTimeout))
	})
}

// controlserverFilter writes:
//
//	filter <hex expr> <hex name> <match>
//	filtererr <hex expr>
//	nofilter
//	verify <hex expr> <hex MetricsExportData JSON> <error>
func controlserverFilter(path string) error {
	names := []string{"gvisor_fs_opens", "gvisor_net_tx", "process_cpu", "", "fs_gvisor"}
	return createText(path, func(w *bufio.Writer) {
		for _, expr := range []string{"^gvisor_(fs|net)_", "cpu$", "gvisor", "^$", "(?P<x>fs)_", "[a-c]+_", "gvisor_fs_opens"} {
			o := controlapi.MetricsExportOpts{OnlyMetrics: expr}
			f, err := o.FilterFunc()
			if err != nil {
				panic(err)
			}
			for _, n := range names {
				fmt.Fprintf(w, "filter %s %s %t\n", urpcHex([]byte(expr)), urpcHex([]byte(n)), f(&prometheus.Metric{Name: n}))
			}
		}
		for _, expr := range []string{"(", "[z-a]", "a**"} {
			o := controlapi.MetricsExportOpts{OnlyMetrics: expr}
			if _, err := o.FilterFunc(); err == nil {
				panic(expr)
			}
			fmt.Fprintf(w, "filtererr %s\n", urpcHex([]byte(expr)))
		}
		if f, err := (&controlapi.MetricsExportOpts{}).FilterFunc(); f == nil && err == nil {
			fmt.Fprintf(w, "nofilter\n")
		}
		mk := func(names ...string) *controlapi.MetricsExportData {
			s := &prometheus.Snapshot{When: time.Unix(0, 0).UTC()}
			for i, n := range names {
				v := prometheus.NewInt(int64(i))
				s.Data = append(s.Data, &prometheus.Data{Metric: &prometheus.Metric{Name: n, Type: prometheus.TypeGauge, Help: "h " + n}, Number: v})
			}
			return &controlapi.MetricsExportData{Snapshot: s}
		}
		for _, c := range []struct {
			expr string
			data *controlapi.MetricsExportData
		}{
			{"^gvisor_", mk("gvisor_a", "gvisor_b")},
			{"^gvisor_", mk("gvisor_a", "other", "gvisor_b")},
			{"", mk("other")},
			{"^x", &controlapi.MetricsExportData{}},
		} {
			o := controlapi.MetricsExportOpts{OnlyMetrics: c.expr}
			fmt.Fprintf(w, "verify %s %s %s\n", urpcHex([]byte(c.expr)), urpcHex(mustJSON(c.data)), urpcErr(o.Verify(c.data)))
		}
	})
}
