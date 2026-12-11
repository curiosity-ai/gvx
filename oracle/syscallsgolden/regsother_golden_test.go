//go:build !amd64

package syscallsgolden

// The fixture's ELF (sysELF) and its scripts are x86-64, so the fixture
// runs only on linux/amd64. These stubs let the package build on other
// architectures, where oracle/hostgolden compiles it and skips the steps
// that need the fixture.

import "z.gfire.dev/gvx/pkg/sentry/arch"

func sysSetCall(r *arch.Registers, p *[7]uint64) {
	panic("the syscalls fixture runs x86-64 code only")
}

func sysSetFault(r *arch.Registers, fl *sysFault) {
	panic("the syscalls fixture runs x86-64 code only")
}
