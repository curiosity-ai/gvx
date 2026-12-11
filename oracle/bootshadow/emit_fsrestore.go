//go:build ignore

// Copied with emit.go into the runsc/boot shadow package (see emit.go).

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"google.golang.org/protobuf/proto"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fscheckpoint"
	fspb "z.gfire.dev/gvx/pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
)

// fsrBundle describes one bundle of a filesystem restore case: its manifest
// and the sizes of its pages metadata and multi-tar files, whose bytes are
// i%251.
type fsrBundle struct {
	Version  uint64  `json:"v"`
	PageSize uint64  `json:"ps"`
	Endian   string  `json:"e"`
	MFs      [][]any `json:"mfs,omitempty"`   // [container, path, pmStart, pmEnd, pagesStart]
	Tmpfs    [][]any `json:"tmpfs,omitempty"` // [container, path, tarStart, tarEnd]
	PM       int     `json:"pm"`
	Tar      int     `json:"tar"`
}

type fsrCase struct {
	Bundles []fsrBundle `json:"b"`
	// Ops: ["mf", container, path, cid], ["tar", container, path, cid],
	// ["wait", cid], ["done", cid, err].
	Ops [][]string `json:"ops"`
}

func fsrPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// fsrErr hides the two entries of an ambiguous match, which Go names in map
// order.
func fsrErr(err error) string {
	s := errStr(err)
	if i := strings.Index(s, " (matches both "); i >= 0 {
		s = s[:i] + " (matches both ...)"
	}
	return s
}

// Filesystem restore cases: startFSRestore over in-memory manifests, then
// memoryFileLoadArgs, tmpfsSourceTar, and wait; plus the file count checks
// of makeFSRestoreOptsForLocalCheckpoint and convertToKernelFSSaveOpts.
func emitFSRestoreCases() {
	u64 := func(v any) uint64 { return uint64(v.(float64)) }
	str := func(v any) string { return v.(string) }
	for _, js := range []string{
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["c1","/",0,10,0],["c1","/tmp",10,30,8192]],"tmpfs":[["c1","/",0,100],["c1","/tmp",100,300]],"pm":30,"tar":300}],"ops":[["mf","c1","/","c1"],["tar","c1","/","c1"],["mf","c1","/tmp","c1"],["tar","c1","/tmp","c1"],["mf","c1","/x","c1"],["tar","c2","/","c2"],["done","c1",""],["done","c1",""],["wait","c1"],["wait","c3"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["","/",0,5,0]],"tmpfs":[["","/",0,7]],"pm":5,"tar":7}],"ops":[["mf","app","/","app"],["tar","app","/","app"],["done","app","boom"],["wait","app"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["a","/d",0,5,0],["b","/d",5,9,4096]],"pm":9,"tar":0}],"ops":[["mf","","/d","x"],["wait","x"],["mf","a","/d","a"],["mf","c","/d","c"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["c","/",5,4,0],["c","/a",0,50,0],["c","/b",0,5,100]],"tmpfs":[["c","/",9,3],["c","/a",0,99]],"pm":10,"tar":10}],"ops":[["mf","c","/","c"],["wait","c"],["mf","c","/a","c2"],["mf","c","/b","c3"],["tar","c","/","c4"],["tar","c","/a","c5"],["wait","c5"]]}`,
		`{"b":[{"v":2,"ps":4096,"e":"little","pm":0,"tar":0}],"ops":[["mf","c","/","c"],["tar","c","/","c"],["wait","c"]]}`,
		`{"b":[{"v":1,"ps":8192,"e":"little","pm":0,"tar":0}],"ops":[["wait","c"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"big","pm":0,"tar":0}],"ops":[["wait","c"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["c","/",0,1,0],["c","/",1,2,0]],"pm":2,"tar":0}],"ops":[["wait","c"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["c","/",0,1,0]],"pm":2,"tar":0},{"v":1,"ps":4096,"e":"little","tmpfs":[["c","/",0,1]],"pm":0,"tar":2}],"ops":[["mf","c","/","c"]]}`,
		`{"b":[{"v":1,"ps":4096,"e":"little","mfs":[["c","/",0,1,0]],"tmpfs":[["c","/",0,2]],"pm":2,"tar":2},{"v":0,"ps":4096,"e":"little","mfs":[["c","/b",1,2,4096]],"tmpfs":[["c","/b",1,2]],"pm":2,"tar":2}],"ops":[["mf","c","/","c"],["tar","c","/","c"],["mf","c","/b","c"],["tar","c","/b","c"],["done","c",""],["done","c",""],["wait","c"]]}`,
	} {
		var c fsrCase
		if err := json.Unmarshal([]byte(js), &c); err != nil {
			panic(err)
		}
		var optsList []fsRestoreOpts
		for _, b := range c.Bundles {
			pb := &fspb.Manifest{Version: b.Version, RunscVersion: "rv", PageSize: b.PageSize, Endian: b.Endian}
			for _, m := range b.MFs {
				pb.MemoryFiles = append(pb.MemoryFiles, &fspb.MemoryFile{
					ResourceId:         &fspb.ResourceID{ContainerName: str(m[0]), Path: str(m[1])},
					PagesMetadataStart: u64(m[2]), PagesMetadataEnd: u64(m[3]), PagesStart: u64(m[4]),
				})
			}
			for _, t := range b.Tmpfs {
				pb.Tmpfs = append(pb.Tmpfs, &fspb.Tmpfs{
					ResourceId: &fspb.ResourceID{ContainerName: str(t[0]), Path: str(t[1])},
					TarStart:   u64(t[2]), TarEnd: u64(t[3]),
				})
			}
			mb, err := proto.Marshal(pb)
			if err != nil {
				panic(err)
			}
			pf, err := fd.Open("/dev/null", os.O_RDONLY, 0)
			if err != nil {
				panic(err)
			}
			optsList = append(optsList, fsRestoreOpts{
				ManifestFile:      io.NopCloser(bytes.NewReader(mb)),
				MultiTarFile:      io.NopCloser(bytes.NewReader(fsrPattern(b.Tar))),
				PagesMetadataFile: io.NopCloser(bytes.NewReader(fsrPattern(b.PM))),
				PagesFile:         stateio.NewPagesFileFDReaderDefault(int32(pf.Release()), 2),
			})
		}
		fsr, err := startFSRestore(optsList)
		if err != nil {
			panic(err)
		}
		var res []string
		done := map[string][]func(error){}
		for _, op := range c.Ops {
			switch op[0] {
			case "mf":
				r, lo, err := fsr.memoryFileLoadArgs(checkpoint.ResourceID{ContainerName: op[1], Path: op[2]}, op[3])
				switch {
				case err != nil:
					res = append(res, fmt.Sprintf("mf err=%q", fsrErr(err)))
				case r == nil:
					res = append(res, "mf none")
				default:
					b, _ := io.ReadAll(r)
					first := -1
					if len(b) > 0 {
						first = int(b[0])
					}
					res = append(res, fmt.Sprintf("mf n=%d first=%d off=%d pf=%t", len(b), first, lo.PagesFileOffset, lo.PagesFile != nil))
					done[op[3]] = append(done[op[3]], lo.DoneCallback)
				}
			case "tar":
				r, err := fsr.tmpfsSourceTar(checkpoint.ResourceID{ContainerName: op[1], Path: op[2]}, op[3])
				switch {
				case err != nil:
					res = append(res, fmt.Sprintf("tar err=%q", fsrErr(err)))
				case r == nil:
					res = append(res, "tar none")
				default:
					b, _ := io.ReadAll(r)
					first := -1
					if len(b) > 0 {
						first = int(b[0])
					}
					res = append(res, fmt.Sprintf("tar n=%d first=%d", len(b), first))
				}
			case "done":
				cbs := done[op[1]]
				var err error
				if op[2] != "" {
					err = fmt.Errorf("%s", op[2])
				}
				cbs[0](err)
				done[op[1]] = cbs[1:]
				res = append(res, "done")
			case "wait":
				res = append(res, fmt.Sprintf("wait err=%q", fsrErr(fsr.wait(op[1]))))
			}
		}
		p("case ckp fsr %s", js)
		p("fsr %s", strings.Join(res, " | "))
	}
	// The file count checks.
	open := func(n int) []*fd.FD {
		var fds []*fd.FD
		for i := 0; i < n; i++ {
			f, err := fd.Open("/dev/null", os.O_RDONLY, 0)
			if err != nil {
				panic(err)
			}
			fds = append(fds, f)
		}
		return fds
	}
	for _, n := range []int{0, 3, 4, 8} {
		opts, err := makeFSRestoreOptsForLocalCheckpoint(&Args{FSRestoreFDs: open(n), NumCPU: 2})
		p("case ckp fsropts %d", n)
		p("fsropts n=%d err=%q", len(opts), errStr(err))
		for _, o := range opts {
			o.ManifestFile.Close()
			o.MultiTarFile.Close()
			o.PagesMetadataFile.Close()
			o.PagesFile.Close()
		}
	}
	for _, c := range []struct {
		paths []string
		files int
		gofer bool
	}{
		{nil, 4, false},
		{nil, 3, false},
		{[]string{"/a", "c:/b"}, 4, false},
		{[]string{"x=/a", "y=/b"}, 8, false},
		{[]string{"x=/a", "y=/b"}, 4, false},
		{[]string{"x=/a"}, 1, true},
	} {
		bundles, err := fscheckpoint.ParseBundles(c.paths)
		if err != nil {
			panic(err)
		}
		args := sentryapi.FSSaveArgs{Paths: bundles, ExitAfterSaving: c.files == 8, UseCheckpointGofer: c.gofer}
		for _, f := range open(c.files) {
			args.Files = append(args.Files, f.ReleaseToFile("payload"))
		}
		opts, err := convertToKernelFSSaveOpts(&args)
		p("case ckp fssaveopts %s %d %t", mustJSON(c.paths), c.files, c.gofer)
		if err != nil {
			p("fssaveopts err=%q", errStr(err))
		} else {
			var ps []string
			for _, b := range opts.Bundles {
				ps = append(ps, mustJSON(b.Paths))
			}
			p("fssaveopts n=%d exit=%t version=%t paths=%s", len(opts.Bundles), opts.ExitAfterSaving, opts.RunscVersion != "", strings.Join(ps, ";"))
			opts.Close()
		}
		args.Close()
	}
}
