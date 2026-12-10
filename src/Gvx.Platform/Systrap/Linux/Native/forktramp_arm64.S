// The linux/arm64 trampoline page of the systrap engine
// (Gvx.Sentry.Platform.Systrap.LinuxStubCode). scripts/systrap-tramp-arm64.sh
// assembles it into Generated/ForkTrampolineArm64.g.cs.
//
// The page replaces forkStub of subprocess_linux.go, whose child runs Go code
// between the fork and the stub; .NET cannot run managed code in a forked
// child. It also holds the arm64 helpers of lib_arm64.s and
// icache_xplat_arm64.s as C-ABI leaf functions. tests/golden/systrapa64
// pins their instructions against the Go assembler.
//
// The code must need no relocations: the platform copies the bytes into a
// page of its own.

	.text
	.p2align 2

// long tr_fork(flags x0, sock_fprog *x1, ppid x2, stub x3, rseq area x4,
//              rseq len x5)
//
// The parent blocks all signals around clone and returns the child pid or
// the negated errno. The child first unregisters the rseq area that the C
// library registered for the calling thread (x4 = 0 for none; Go:
// createStubWithoutRseq). Then it does what the child of forkStub does in
// Go: setsid, reset the handled signals to SIG_DFL (as afterForkInChild
// does), install the sysmsg handler for the signals at tr_sigs with the
// sigaction at tr_sigaction (Go: sysmsgSigactions), unmask all signals, set
// no_new_privs, install the seccomp filter with TSYNC (exit with ENOTUNIQ if
// a thread failed to sync), and branch to the stub with x7 = the parent pid
// (Go: stubCall). arm64 has no cpuid faulting (Go: enableCpuidFault is a
// no-op). A failing step exits with its errno.
tr_fork:
	stp	x29, x30, [sp, #-128]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	stp	x21, x22, [sp, #32]
	stp	x23, x24, [sp, #48]
	mov	x19, x0
	mov	x20, x1
	mov	x21, x2
	mov	x22, x3
	mov	x23, x4
	mov	x24, x5
	// rt_sigprocmask(SIG_SETMASK, &all, &old, 8); old at sp+64.
	mov	x9, #-1
	str	x9, [sp, #72]
	mov	x0, #2
	add	x1, sp, #72
	add	x2, sp, #64
	mov	x3, #8
	mov	x8, #135
	svc	#0
	tbnz	x0, #63, tr_parent_out
	// clone(flags, 0, 0, 0, 0)
	mov	x0, x19
	mov	x1, #0
	mov	x2, #0
	mov	x3, #0
	mov	x4, #0
	mov	x8, #220
	svc	#0
	cbz	x0, tr_child
	mov	x19, x0
	// rt_sigprocmask(SIG_SETMASK, &old, NULL, 8)
	mov	x0, #2
	add	x1, sp, #64
	mov	x2, #0
	mov	x3, #8
	mov	x8, #135
	svc	#0
	mov	x0, x19
tr_parent_out:
	ldp	x19, x20, [sp, #16]
	ldp	x21, x22, [sp, #32]
	ldp	x23, x24, [sp, #48]
	ldp	x29, x30, [sp], #128
	ret

tr_child:
	cbz	x23, tr_no_rseq
	// rseq(area, len, RSEQ_FLAG_UNREGISTER, RSEQ_SIG)
	mov	x0, x23
	mov	x1, x24
	mov	x2, #1
	movz	w3, #0xbc00
	movk	w3, #0xd428, lsl #16
	mov	x8, #293
	svc	#0
	tbnz	x0, #63, tr_exit_err
tr_no_rseq:
	// setsid()
	mov	x8, #157
	svc	#0
	tbnz	x0, #63, tr_exit_err
	mov	x19, #1
tr_sigloop:
	// rt_sigaction(sig, NULL, &old, 8); old at sp+80.
	stp	xzr, xzr, [sp, #80]
	stp	xzr, xzr, [sp, #96]
	mov	x0, x19
	mov	x1, #0
	add	x2, sp, #80
	mov	x3, #8
	mov	x8, #134
	svc	#0
	cbnz	x0, tr_signext
	ldr	x9, [sp, #80]
	cmp	x9, #1
	b.ls	tr_signext
	// A handler: back to SIG_DFL with no flags.
	stp	xzr, xzr, [sp, #80]
	mov	x0, x19
	add	x1, sp, #80
	mov	x2, #0
	mov	x3, #8
	mov	x8, #134
	svc	#0
tr_signext:
	add	w19, w19, #1
	cmp	w19, #65
	b.lo	tr_sigloop
	adr	x19, tr_sigs
tr_sigact:
	ldrb	w0, [x19]
	cbz	w0, tr_sigdone
	adr	x1, tr_sigaction
	mov	x2, #0
	mov	x3, #8
	mov	x8, #134
	svc	#0
	tbnz	x0, #63, tr_exit_err
	add	x19, x19, #1
	b	tr_sigact
tr_sigdone:
	// rt_sigprocmask(SIG_SETMASK, &none, NULL, 8)
	str	xzr, [sp, #72]
	mov	x0, #2
	add	x1, sp, #72
	mov	x2, #0
	mov	x3, #8
	mov	x8, #135
	svc	#0
	tbnz	x0, #63, tr_exit_err
	// prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	mov	x0, #38
	mov	x1, #1
	mov	x2, #0
	mov	x3, #0
	mov	x4, #0
	mov	x8, #167
	svc	#0
	tbnz	x0, #63, tr_exit_err
	// seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, fprog)
	mov	x0, #1
	mov	x1, #1
	mov	x2, x20
	mov	x8, #277
	svc	#0
	tbnz	x0, #63, tr_exit_err
	cbnz	x0, tr_exit_notuniq
	mov	x7, x21
	br	x22
tr_exit_notuniq:
	mov	x0, #76
	mov	x8, #93
	svc	#0
	udf	#0
tr_exit_err:
	neg	x0, x0
	mov	x8, #93
	svc	#0
	udf	#0

// long tr_cputicks(void): the virtual counter (Go: cputicks of lib_arm64.s).
tr_cputicks:
	isb
	mrs	x0, cntvct_el0
	ret

// long tr_cntfrq(void): the counter frequency (Go: getCNTFRQ of lib_arm64.s).
tr_cntfrq:
	mrs	x0, cntfrq_el0
	ret

// long tr_dczid(void): DCZID_EL0 (Go: readDCZID of icache_xplat_arm64.s).
tr_dczid:
	mrs	x0, dczid_el0
	ret

// void tr_flush_icache(addr x0, length x1) (Go: flushICache of
// icache_xplat_arm64.s): cleans the D-cache to the point of unification and
// invalidates the I-cache for [addr, addr+length), with the line sizes of
// CTR_EL0. The instructions are those that the Go assembler emits for
// flushICache after its two argument loads.
tr_flush_icache:
	add	x1, x1, x0
	mrs	x3, ctr_el0
	ubfx	x4, x3, #16, #4
	orr	x5, xzr, #4
	lsl	x4, x5, x4
	sub	x5, x4, #1
	bic	x2, x0, x5
tr_dc_loop:
	cmp	x2, x1
	b.hs	tr_dc_done
	dc	cvau, x2
	add	x2, x2, x4
	b	tr_dc_loop
tr_dc_done:
	dsb	ish
	and	x4, x3, #15
	orr	x5, xzr, #4
	lsl	x4, x5, x4
	sub	x5, x4, #1
	bic	x2, x0, x5
tr_ic_loop:
	cmp	x2, x1
	b.hs	tr_ic_done
	ic	ivau, x2
	add	x2, x2, x4
	b	tr_ic_loop
tr_ic_done:
	dsb	ish
	isb
	ret

	.p2align 3
// The signals that get the sysmsg handler, zero-terminated: SIGSYS, SIGBUS,
// SIGFPE, SIGILL, SIGCHLD, SIGTRAP, SIGSEGV.
tr_sigs:
	.byte	31, 7, 8, 4, 17, 5, 11, 0
// The struct sigaction of the sysmsg handler, which the platform fills.
tr_sigaction:
	.quad	0, 0, 0, 0
tr_end:
