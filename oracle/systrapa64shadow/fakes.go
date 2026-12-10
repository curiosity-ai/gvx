//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapa64.go
// copies it next to the arm64 helpers of the systrap package. It stands in
// for the engine types and host calls that the helpers touch.

package main

import (
	"fmt"
	"sync/atomic"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/systrapa64shadow/arch"
)

// The access types that ESRAccessType returns inside package hostarch.
var (
	NoAccess = hostarch.NoAccess
	Read     = hostarch.Read
	Write    = hostarch.Write
	Execute  = hostarch.Execute
)

// AccessType is hostarch.AccessType.
type AccessType = hostarch.AccessType

// thread stands in for the stub thread.
type thread struct {
	tgid     int32
	tid      int32
	initRegs arch.Registers
}

// a64SetRegs records the registers that setRegs receives.
var a64SetRegs []arch.Registers

func (t *thread) setRegs(regs *arch.Registers) error {
	a64SetRegs = append(a64SetRegs, *regs)
	return nil
}

// subprocess stands in for the subprocess.
type subprocess struct{}

// syscallThread stands in for the syscall thread.
type syscallThread struct {
	thread        *thread
	stubAddr      uintptr
	sentryMessage *syscallSentryMessage
	seccompNotify atomic.Int32
}

func (t *syscallThread) maskAllSignalsAttached() {}

func (t *syscallThread) waitForSeccompNotify() error { return nil }

// syscallStubMessageOff is set by the emitter (hostpage_xplat.go: the host
// page size on arm64).
var syscallStubMessageOff uintptr

// a64Calls records the host calls of detach.
var a64Calls []string

func a64RawSyscallErrno(trap, a1, a2, a3 uintptr) unix.Errno {
	a64Calls = append(a64Calls, fmt.Sprintf("%d:%d:%d:%d", trap, a1, a2, a3))
	return 0
}

// a64CNTFRQ is the value that getCNTFRQ returns.
var a64CNTFRQ int64

func getCNTFRQ() int64 { return a64CNTFRQ }
