//go:build ignore

// This file is not part of the oracle build. oracle/golden_shimutils.go
// copies it next to the sources of .references/pkg/shim/v1/utils into a
// temporary main package, so it reaches the unexported helpers and can point
// the kubelet, mountinfo, and fusectl paths and statfs at fixtures under a
// temporary root, which prints as $ROOT. It never touches the host's mounts.
//
// Each line is "<case> <result>"; tests/Gvx.Tests/ShimUtilsGoldenTests.cs
// builds the same cases and compares the lines.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
)

var root string

func norm(s string) string { return strings.ReplaceAll(s, root, "$ROOT") }

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + norm(strings.ReplaceAll(err.Error(), "\n", "|"))
}

func specText(s *specs.Spec) string {
	b, err := json.Marshal(&specs.Spec{Annotations: s.Annotations, Mounts: s.Mounts})
	if err != nil {
		panic(err)
	}
	return norm(string(b))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func mkdir(p string) { must(os.MkdirAll(filepath.Join(root, p), 0o755)) }

func write(p, data string) {
	mkdir(filepath.Dir(p))
	must(os.WriteFile(filepath.Join(root, p), []byte(data), 0o644))
}

// fakeStatfs answers by the last path element.
func fakeStatfs(path string, st *unix.Statfs_t) error {
	switch filepath.Base(path) {
	case "mem", "gvisorinternaldevshm", "shm":
		*st = unix.Statfs_t{Type: unix.TMPFS_MAGIC, Frsize: 4096, Bsize: 1024, Blocks: 256}
	case "zerofr":
		*st = unix.Statfs_t{Type: unix.TMPFS_MAGIC, Frsize: 0, Bsize: 512, Blocks: 10}
	case "zero":
		*st = unix.Statfs_t{Type: unix.TMPFS_MAGIC, Frsize: 4096, Blocks: 0}
	case "fail":
		return unix.EACCES
	default:
		*st = unix.Statfs_t{Type: 0xef53, Frsize: 4096, Blocks: 100}
	}
	return nil
}

func main() {
	f, err := os.Create(os.Args[1])
	must(err)
	w := bufio.NewWriter(f)
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	root, err = os.MkdirTemp("", "gvx-shimutils-")
	must(err)
	defer os.RemoveAll(root)
	kubeletPodsDir = filepath.Join(root, "pods")
	mountinfoPath = filepath.Join(root, "mountinfo")
	fuseConnectionsDir = filepath.Join(root, "fusectl")
	statfs = fakeStatfs

	// Pure helpers.
	for _, k := range []string{"dev.gvisor.spec.mount.vol.type", "dev.gvisor.spec.mount.a.b.c", "dev.gvisor.spec.mount.", "other.key", "dev.gvisor.spec.mount.x"} {
		p("key %q %v %q %q", k, isVolumeKey(k), volumeName(k), volumeFieldName(k))
	}
	for _, o := range []string{"", "size=1", "rw,size=2k", "rw,nosize=1", " size=1", "rw,"} {
		p("hassize %q %v", o, hasSizeOption(o))
	}
	for _, c := range [][2]string{{"/a/b", "/a"}, {"/a", "/a/"}, {"/ab", "/a"}, {"/a/../b", "/b"}, {"/x", "/"}, {"rel", "rel"}, {"/a/b", "/a/b/c"}} {
		p("subpath %q %q %v", c[0], c[1], isMountOrSubpath(c[0], c[1]))
	}
	p("lockpath %s", CleanupLockPath("/run/gvx", "ctr-1"))
	ann := map[string]string{"dev.gvisor.empty-dir.v.force-shared": "true", "dev.gvisor.empty-dir.w.force-shared": "maybe", "dev.gvisor.empty-dir.x.force-shared": "0"}
	for _, v := range []string{"v", "w", "x", "y"} {
		p("forceshared %s %v", v, emptyDirForceShared(ann, v))
	}
	logs := []*specs.Spec{
		nil,
		{},
		{Annotations: map[string]string{"io.kubernetes.cri.container-type": "sandbox", "io.kubernetes.cri.sandbox-log-directory": "/var/log/pods/ns_name_uid1"}},
		{Annotations: map[string]string{"io.kubernetes.cri.container-type": "container", "io.kubernetes.cri.sandbox-log-directory": "rel/../x"}},
	}
	for i, s := range logs {
		sandbox, user := "-", "-"
		if s != nil {
			sandbox, user = fmt.Sprint(IsSandbox(s)), UserLogPath(s)
		}
		p("logs %d %s %q %q", i, sandbox, user, PanicLogPath(s))
	}
	mountinfo := strings.Join([]string{
		"36 35 0:51 / /mnt/fuse rw - fuse.sshfs host:/ rw",
		"37 35 0:52 / /mnt/fuse/sub rw shared:1 - fuse /dev/fuse rw",
		"38 35 0:52 / /mnt/dup rw - fuse /dev/fuse rw",
		"39 35 0:53 / /mnt/ext4 rw - ext4 /dev/sda rw",
		"40 35 0:x / /mnt/badminor rw - fuse x rw",
		"41 35 0:54 / /var/lib/kubelet/pods/uid1/volumes/kubernetes.io~csi/v/mount rw - fuse.gcsfuse x rw",
		"42 35 0:55 / /var/lib/kubelet/pods/uid1/volume-subpaths/v/c/0 rw - fuseblk x rw",
		"43 35 0:56 / /var/lib/kubelet/pods/uid2/volumes/kubernetes.io~csi/v/mount rw - fuse x rw",
		"44 35 0:57 / /var/lib/kubelet/pods/uid1/volumes/other/v rw - fuse x rw",
		"short line",
		"45 35 0:58 / /mnt/nosep rw fuse x rw",
		"46 35 0:59 / /mnt/end rw -",
		"47 35 99999999999:60 / /m rw - fuse x rw",
	}, "\n") + "\n"
	p("parse %v", parseFuseMinorsFromMountinfo(mountinfo, nil))

	// FUSE connections.
	p("findmounts-nofile %v", FindFuseMountMinors([]specs.Mount{{Source: "/mnt"}}))
	p("findpod-nofile %v", FindPodCSIFuseMinors("uid1"))
	write("mountinfo", mountinfo)
	for i, ms := range [][]specs.Mount{nil, {{Source: ""}}, {{Source: "/mnt/fuse"}}, {{Source: "/mnt/fuse/sub/x/.."}}, {{Source: "/mnt"}}, {{Source: "/mnt/dup"}, {Source: "/m/"}}} {
		p("findmounts %d %v", i, FindFuseMountMinors(ms))
	}
	for _, uid := range []string{"", "uid1", "uid2", "uid3"} {
		p("findpod %q %v", uid, FindPodCSIFuseMinors(uid))
	}
	p("abort-nodir %s", errText(AbortFuseMinors([]uint32{51, 52})))
	mkdir("fusectl/51")
	write("fusectl/51/abort", "")
	mkdir("fusectl/52/abort")
	p("abort %s", errText(AbortFuseMinors([]uint32{51, 52, 53})))
	b, _ := os.ReadFile(filepath.Join(root, "fusectl/51/abort"))
	p("abort-file %q", b)
	p("abort-none %s", errText(AbortFuseMinors(nil)))

	// Specs on disk.
	sandboxSpec := &specs.Spec{Version: "1.0.2", Annotations: map[string]string{
		"io.kubernetes.cri.sandbox-uid": "pod-uid-9", FuseAbortOnTeardownAnnotation: "true"}}
	must(os.MkdirAll(filepath.Join(root, "bundles", "sb1"), 0o755))
	p("writespec %s", errText(WriteSpec(filepath.Join(root, "bundles", "sb1"), sandboxSpec)))
	b, _ = os.ReadFile(filepath.Join(root, "bundles", "sb1", "config.json"))
	p("written %s", b)
	write("bundles/bad/config.json", "{")
	write("bundles/sb2/config.json", `{"annotations":{"io.kubernetes.cri.sandbox-log-directory":"/var/log/pods/a_b_c_d"}}`)
	for _, d := range []string{"sb1", "bad", "missing"} {
		s, err := ReadSpec(filepath.Join(root, "bundles", d))
		ver := ""
		if s != nil {
			ver = s.Version
		}
		p("readspec %s %q %s", d, ver, errText(err))
	}
	ctr := func(sb string, extra map[string]string) *specs.Spec {
		a := map[string]string{"io.kubernetes.cri.sandbox-id": sb}
		for k, v := range extra {
			a[k] = v
		}
		return &specs.Spec{Annotations: a}
	}
	bundle := filepath.Join(root, "bundles", "ctr")
	type udCase struct {
		s      *specs.Spec
		bundle string
	}
	for i, c := range []udCase{
		{nil, bundle},
		{&specs.Spec{}, bundle},
		{&specs.Spec{Annotations: map[string]string{"io.kubernetes.cri.sandbox-uid": "u0", "io.kubernetes.cri.sandbox-log-directory": "/x/a_b_c"}}, ""},
		{&specs.Spec{Annotations: map[string]string{"io.kubernetes.cri.sandbox-log-directory": "/var/log/pods/olduid"}}, ""},
		{&specs.Spec{Annotations: map[string]string{"io.kubernetes.cri.sandbox-log-directory": "/var/log/pods/ns_name_newuid"}}, ""},
		{&specs.Spec{Annotations: map[string]string{"io.kubernetes.cri.sandbox-log-directory": "/var/log/pods/a_b"}}, ""},
		{ctr("sb1", nil), bundle},
		{ctr("sb1", nil), ""},
		{ctr("sb2", nil), bundle},
		{ctr("bad", nil), bundle},
		{ctr("missing", nil), bundle},
		{ctr("", nil), bundle},
	} {
		uid, err := PodUID(c.s, c.bundle)
		p("poduid %d %q %s", i, uid, errText(err))
		p("fuseabort %d %v", i, FuseAbortOnTeardown(c.s, c.bundle))
	}
	p("fuseabort-own %v", FuseAbortOnTeardown(ctr("sb2", map[string]string{FuseAbortOnTeardownAnnotation: "true"}), ""))

	// Gofer PIDs.
	write("runsc/c1_sandbox:c1.state", `{"goferPid":123}`)
	write("runsc/c2_sandbox:sb9.state", `{"goferPid":456}`)
	write("runsc/c2_sandbox:c2.state", `{"goferPid":789}`)
	write("runsc/c3_sandbox:c3.state", `{"goferPid":"x"}`)
	write("runsc/c4_sandbox:c4.state", `{"goferPid":-5}`)
	write("bundles/c2/config.json", `{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb9"}}`)
	write("bundles/c5/config.json", `{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb8"}}`)
	runscRoot := filepath.Join(root, "runsc")
	for _, c := range [][3]string{{runscRoot, "", "c1"}, {runscRoot, filepath.Join(root, "bundles/c2"), "c2"}, {runscRoot, "", "c2"},
		{runscRoot, "", "c3"}, {runscRoot, "", "c4"}, {runscRoot, filepath.Join(root, "bundles/c5"), "c5"}, {"", "", "c1"}, {runscRoot, "", ""},
		{runscRoot, filepath.Join(root, "bundles/missing"), "c1"}} {
		p("goferpid %s %s %q %d", norm(c[0]), norm(c[1]), c[2], FindGoferPID(c[0], c[1], c[2]))
	}
	p("dead %v %v", IsProcessDeadOrZombie(os.Getpid()), IsProcessDeadOrZombie(0x7ffffff0))
	stop := make(chan struct{})
	close(stop)
	p("waitexit-dead %s", errText(WaitForProcessExit(0x7ffffff0, stop)))
	p("waitexit-stopped %s", errText(WaitForProcessExit(os.Getpid(), stop)))

	// AbortContainerFuse.
	write("bundles/fc/config.json", `{"mounts":[{"destination":"/d","source":"/mnt/fuse"}]}`)
	for _, c := range [][3]string{{"uid1", "", "c"}, {"", filepath.Join(root, "bundles/fc"), "c"}, {"", filepath.Join(root, "bundles/missing"), "c"}, {"", "", "c"}} {
		p("abortcontainer %q %s %s", c[0], norm(c[1]), errText(AbortContainerFuse(c[0], c[1], c[2])))
	}

	// Cleanup.
	var c Cleanup
	key := CleanupLockPath(filepath.Join(root, "locks"), "ctr")
	ran := 0
	p("cleanup-ok %s", errText(c.Run(context.Background(), key, func() error { ran++; return nil })))
	p("cleanup-err %s", errText(c.Run(context.Background(), key, func() error { ran++; return errors.New("boom") })))
	_, statErr := os.Lstat(key)
	p("cleanup-after ran=%d removed=%v", ran, os.IsNotExist(statErr))
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	p("cleanup-canceled %s ran=%d", errText(c.Run(cctx, key, func() error { ran++; return nil })), ran)
	write("locks/file", "")
	p("cleanup-baddir %s", errText(c.Run(context.Background(), filepath.Join(root, "locks/file/x"), func() error { ran++; return nil })))

	// Volume annotations.
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/mem")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/disk")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/zerofr")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/full")
	write("pods/uid1/volumes/kubernetes.io~empty-dir/full/data", "x")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/selfstore")
	write("pods/uid1/volumes/kubernetes.io~empty-dir/selfstore/.gvisor.filestore.1", "")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/gke-gcsfuse-tmp")
	write("pods/uid1/volumes/kubernetes.io~empty-dir/gke-gcsfuse-tmp/sock", "")
	mkdir("pods/uid1/volumes/kubernetes.io~empty-dir/forced")
	mkdir("pods/uid1/volumes/kubernetes.io~secret/sec")
	mkdir("pods/uid1/volumes/a/twice")
	mkdir("pods/uid1/volumes/b/twice")
	pods := filepath.Join(root, "pods")
	sandboxAnn := func(kv ...string) map[string]string {
		a := map[string]string{"io.kubernetes.cri.container-type": "sandbox", "io.kubernetes.cri.sandbox-uid": "uid1"}
		for i := 0; i+1 < len(kv); i += 2 {
			a[kv[i]] = kv[i+1]
		}
		return a
	}
	ctrAnn := func(kv ...string) map[string]string {
		a := map[string]string{"io.kubernetes.cri.container-type": "container"}
		for i := 0; i+1 < len(kv); i += 2 {
			a[kv[i]] = kv[i+1]
		}
		return a
	}
	ed := pods + "/uid1/volumes/kubernetes.io~empty-dir/"
	vk := "dev.gvisor.spec.mount."
	vols := []*specs.Spec{
		{Annotations: sandboxAnn(vk+"mem.type", "tmpfs")},
		{Annotations: sandboxAnn(vk+"mem.type", "tmpfs", vk+"mem.options", "rw,size=1m")},
		{Annotations: sandboxAnn(vk+"mem.type", "tmpfs", vk+"mem.options", "ro")},
		{Annotations: sandboxAnn(vk+"disk.type", "bind")},
		{Annotations: sandboxAnn(vk+"zerofr.type", "tmpfs")},
		{Annotations: sandboxAnn(vk+"full.type", "bind")},
		{Annotations: sandboxAnn(vk+"selfstore.type", "bind")},
		{Annotations: sandboxAnn(vk+"gke-gcsfuse-tmp.type", "bind")},
		{Annotations: sandboxAnn(vk+"gke-gcsfuse-tmp.type", "bind", "dev.gvisor.flag.host-uds", "all")},
		{Annotations: sandboxAnn(vk+"forced.type", "tmpfs", "dev.gvisor.empty-dir.forced.force-shared", "true")},
		{Annotations: sandboxAnn(vk+"sec.type", "bind")},
		{Annotations: sandboxAnn(vk+"twice.type", "bind")},
		{Annotations: sandboxAnn(vk+"none.type", "bind")},
		{Annotations: map[string]string{vk + "mem.type": "tmpfs"}},
		{Annotations: sandboxAnn(vk + "mem.share", "pod")},
		{Annotations: ctrAnn(vk+"mem.type", "tmpfs"), Mounts: []specs.Mount{{Destination: "/m", Source: ed + "mem", Type: "bind", Options: []string{"rbind", "rw"}}, {Destination: "/o", Source: "/other", Type: "bind"}}},
		{Annotations: ctrAnn(vk+"full.type", "tmpfs"), Mounts: []specs.Mount{{Destination: "/f", Source: ed + "full", Type: "bind", Options: []string{"rbind"}}}},
		{Annotations: ctrAnn(vk+"gke-gcsfuse-tmp.type", "tmpfs"), Mounts: []specs.Mount{{Destination: "/g", Source: ed + "gke-gcsfuse-tmp", Type: "bind"}}},
		{Annotations: ctrAnn(vk+"forced.type", "tmpfs", "dev.gvisor.empty-dir.forced.force-shared", "true"), Mounts: []specs.Mount{{Destination: "/g", Source: ed + "forced", Type: "bind"}}},
		{Annotations: ctrAnn(vk+"sec.type", "tmpfs"), Mounts: []specs.Mount{{Destination: "/s", Source: pods + "/uid1/volumes/kubernetes.io~secret/sec", Type: "bind"}}},
		{Annotations: ctrAnn(vk+"mem.type", "bind"), Mounts: []specs.Mount{{Destination: "/m", Source: ed + "mem", Type: "bind"}}},
		{Annotations: sandboxAnn(), Mounts: []specs.Mount{{Destination: "/dev/shm", Source: "/run/shm", Type: "bind", Options: []string{"rbind", "rw"}}}},
		{Annotations: sandboxAnn(), Mounts: []specs.Mount{{Destination: "/dev/shm", Type: "tmpfs", Source: "shm"}, {Destination: "/dev/shm", Source: "/run/x/shm", Type: "bind"}}},
		{Annotations: sandboxAnn(vk+"gvisorinternaldevshm.options", "size=5"), Mounts: []specs.Mount{{Destination: "/dev/shm", Source: "/run/fail", Type: "bind"}}},
		{Annotations: ctrAnn(), Mounts: []specs.Mount{{Destination: "/dev/shm", Source: "/run/shm", Type: "bind"}, {Destination: "/dev/shm", Type: "tmpfs"}}},
		{Mounts: []specs.Mount{{Destination: "/dev/shm", Source: "/run/shm", Type: "bind"}}},
		{Annotations: ctrAnn(), Mounts: []specs.Mount{{Destination: "/dev/shm", Source: "/run/shm", Type: "tmpfs"}}},
	}
	for i, s := range vols {
		ok, err := UpdateVolumeAnnotations(s)
		p("volumes %d %v %s %s", i, ok, errText(err), specText(s))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	must(f.Close())
}
