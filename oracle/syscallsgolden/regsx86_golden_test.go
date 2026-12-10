//go:build amd64

package syscallsgolden

// Register helpers of the fixture platform for linux/amd64, the
// architecture of the fixture's ELF (sysELF).

import "z.gfire.dev/gvx/pkg/sentry/arch"

// sysSetCall loads the syscall number and six arguments of p into r, as the
// syscall instruction would leave them.
func sysSetCall(r *arch.Registers, p *[7]uint64) {
	r.Rax, r.Orig_rax, r.Rdi, r.Rsi, r.Rdx, r.R10, r.R8, r.R9 = p[0], p[0], p[1], p[2], p[3], p[4], p[5], p[6]
}

// sysSetFault sets the registers of a vsyscall call at fl.addr.
func sysSetFault(r *arch.Registers, fl *sysFault) {
	r.Rax, r.Rdi, r.Rsi, r.Rip = 0x5a5a, fl.rdi, fl.rsi, fl.addr
}
