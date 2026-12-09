package main

// Benchmark of tpuproxy's host ioctl invocation, which every proxied VFIO and
// accel ioctl makes: a VFIO_DEVICE_GET_IRQ_INFO call with a parameter
// pointer on /dev/null, which the host rejects with ENOTTY. The C# twin is
// bench/Gvx.Benchmarks/TpuproxyBench.cs.

import (
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy/util"
)

func BenchmarkTpuproxyIoctlInvokePtrArg(b *testing.B) {
	fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		b.Fatal(err)
	}
	defer unix.Close(fd)
	info := linux.VFIOIrqInfo{Argsz: 16, Index: 2}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := util.IOCTLInvokePtrArg[uint32](int32(fd), linux.VFIO_DEVICE_GET_IRQ_INFO, &info); err != unix.ENOTTY {
			b.Fatal(err)
		}
	}
}
