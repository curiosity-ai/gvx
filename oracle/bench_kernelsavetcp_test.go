package main

// Benchmark of Kernel.SaveTo over a kernel whose loopback netstack holds 64
// connected TCP endpoints (32 connections over lo) and a listener, with the
// wire engine. bench/Gvx.Benchmarks/KernelSaveTcpBench.cs holds the twin.

import (
	"bytes"
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
)

func BenchmarkKernelSaveTCP(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	kernelBenchNetNS = sockBenchNetNS(b)
	k, t := kernelBenchSetup(b)
	kernelBenchNetNS = nil
	addr := []byte{2, 0, 0x1f, 0x91, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0} // 127.0.0.1:8081
	fl, err := socket.New(t, linux.AF_INET, linux.SOCK_STREAM, 0)
	sockBenchFatal(b, "socket", err)
	b.Cleanup(func() { fl.DecRef(t) })
	l := fl.Impl().(socket.Socket)
	sockBenchFatal(b, "Bind", l.Bind(t, addr))
	sockBenchFatal(b, "Listen", l.Listen(t, 64))
	for i := 0; i < 32; i++ {
		fa, err := socket.New(t, linux.AF_INET, linux.SOCK_STREAM, 0)
		sockBenchFatal(b, "socket", err)
		b.Cleanup(func() { fa.DecRef(t) })
		if err := fa.Impl().(socket.Socket).Connect(t, addr, false); err != nil && err != syserr.ErrConnectStarted {
			b.Fatalf("Connect: %v", err)
		}
		for {
			fd, _, _, err := l.Accept(t, false, 0, false)
			if err == nil {
				fc := t.FDTable().Remove(t, fd)
				b.Cleanup(func() { fc.DecRef(t) })
				break
			}
			if err != syserr.ErrWouldBlock && err != syserr.ErrTryAgain {
				b.Fatalf("Accept: %v", err)
			}
		}
	}
	k.Pause()
	defer k.Unpause()
	var buf bytes.Buffer
	b.Run("Wire64", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			buf.Reset()
			graph := false
			if err := k.SaveTo(k.SupervisorContext(), kernelSaveDiscard{&buf}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph); err != nil {
				b.Fatal(err)
			}
		}
	})
}
