# Fault-recovering copy routines and their SIGSEGV/SIGBUS handler for
# linux/amd64. Port of pkg/safecopy/memcpy_amd64.s, memclr_amd64.s,
# atomic_amd64.s, and sighandler_amd64.s as position-independent machine code.
# scripts/safecopy-thunk.sh assembles this file into
# src/Gvx.Interop/Generated/SafecopyThunkAmd64.g.cs; Gvx.Interop.SafecopyHost
# copies the bytes into a private page, fills the data slots, makes the page
# read-execute, and installs sc_handler for SIGSEGV and SIGBUS.
#
# Calling convention: System V. Every routine returns a 16-byte struct in
# rax:rdx. On success rdx is 0 and rax is 0 (copies) or the loaded value
# (atomics). On a fault rdx is the signal number and rax the fault address.
#
# The handler redirects a fault inside [sc_begin, sc_end) to a fixup: it
# stores the fault address in r10, the signal number in r11, and the fixup
# address in rip. The routines are leaves that touch neither the stack nor
# r10 and r11, so the fixup returns straight to the caller. A fault in a
# REP MOVSB or REP STOSB restarts the 16-byte loops from the point the string
# instruction reached, because fast-string progress can lag the fault by more
# than one register width; the loops then fault again with an exact bound.
# Every other fault goes to the handler that was installed before.

	.intel_syntax noprefix
	.text

sc_begin:

# memcpy(dst rdi, src rsi, n rdx). Overlapping ranges give unspecified data,
# as in Go.
sc_memcpy:
	cmp	rdx, 2048
	jb	.Lc_tail
	cmp	byte ptr [rip + sc_erms], 0
	je	.Lc_tail
	mov	rcx, rdx
sc_memcpy_rep:
	rep movsb
sc_memcpy_rep_end:
	xor	eax, eax
	xor	edx, edx
	ret

sc_memcpy_rep_fix:
	mov	rdx, rcx

.Lc_tail:
	test	rdx, rdx
	je	.Lc_done
	cmp	rdx, 2
	jbe	.Lc_1or2
	cmp	rdx, 4
	jbe	.Lc_3or4
	cmp	rdx, 8
	jb	.Lc_5through7
	je	.Lc_8
	cmp	rdx, 16
	jbe	.Lc_9through16
	cmp	rdx, 32
	jbe	.Lc_17through32
	cmp	rdx, 64
	jbe	.Lc_33through64
	cmp	rdx, 128
	jbe	.Lc_65through128
	cmp	rdx, 256
	jbe	.Lc_129through256

.Lc_257plus:
	sub	rdx, 256
	movdqu	xmm0, [rsi]
	movdqu	[rdi], xmm0
	movdqu	xmm1, [rsi + 16]
	movdqu	[rdi + 16], xmm1
	movdqu	xmm2, [rsi + 32]
	movdqu	[rdi + 32], xmm2
	movdqu	xmm3, [rsi + 48]
	movdqu	[rdi + 48], xmm3
	movdqu	xmm4, [rsi + 64]
	movdqu	[rdi + 64], xmm4
	movdqu	xmm5, [rsi + 80]
	movdqu	[rdi + 80], xmm5
	movdqu	xmm6, [rsi + 96]
	movdqu	[rdi + 96], xmm6
	movdqu	xmm7, [rsi + 112]
	movdqu	[rdi + 112], xmm7
	movdqu	xmm8, [rsi + 128]
	movdqu	[rdi + 128], xmm8
	movdqu	xmm9, [rsi + 144]
	movdqu	[rdi + 144], xmm9
	movdqu	xmm10, [rsi + 160]
	movdqu	[rdi + 160], xmm10
	movdqu	xmm11, [rsi + 176]
	movdqu	[rdi + 176], xmm11
	movdqu	xmm12, [rsi + 192]
	movdqu	[rdi + 192], xmm12
	movdqu	xmm13, [rsi + 208]
	movdqu	[rdi + 208], xmm13
	movdqu	xmm14, [rsi + 224]
	movdqu	[rdi + 224], xmm14
	movdqu	xmm15, [rsi + 240]
	movdqu	[rdi + 240], xmm15
	cmp	rdx, 256
	lea	rsi, [rsi + 256]
	lea	rdi, [rdi + 256]
	jge	.Lc_257plus
	jmp	.Lc_tail

.Lc_1or2:
	movzx	eax, byte ptr [rsi]
	mov	[rdi], al
	movzx	ecx, byte ptr [rsi + rdx - 1]
	mov	[rdi + rdx - 1], cl
	jmp	.Lc_done
.Lc_3or4:
	movzx	eax, word ptr [rsi]
	mov	[rdi], ax
	movzx	ecx, word ptr [rsi + rdx - 2]
	mov	[rdi + rdx - 2], cx
	jmp	.Lc_done
.Lc_5through7:
	mov	eax, [rsi]
	mov	[rdi], eax
	mov	ecx, [rsi + rdx - 4]
	mov	[rdi + rdx - 4], ecx
	jmp	.Lc_done
.Lc_8:
	# A separate case for 8 writes pointers atomically.
	mov	rax, [rsi]
	mov	[rdi], rax
	jmp	.Lc_done
.Lc_9through16:
	mov	rax, [rsi]
	mov	[rdi], rax
	mov	rcx, [rsi + rdx - 8]
	mov	[rdi + rdx - 8], rcx
	jmp	.Lc_done
.Lc_17through32:
	movdqu	xmm0, [rsi]
	movdqu	[rdi], xmm0
	movdqu	xmm1, [rsi + rdx - 16]
	movdqu	[rdi + rdx - 16], xmm1
	jmp	.Lc_done
.Lc_33through64:
	movdqu	xmm0, [rsi]
	movdqu	[rdi], xmm0
	movdqu	xmm1, [rsi + 16]
	movdqu	[rdi + 16], xmm1
	movdqu	xmm2, [rsi + rdx - 32]
	movdqu	[rdi + rdx - 32], xmm2
	movdqu	xmm3, [rsi + rdx - 16]
	movdqu	[rdi + rdx - 16], xmm3
	jmp	.Lc_done
.Lc_65through128:
	movdqu	xmm0, [rsi]
	movdqu	[rdi], xmm0
	movdqu	xmm1, [rsi + 16]
	movdqu	[rdi + 16], xmm1
	movdqu	xmm2, [rsi + 32]
	movdqu	[rdi + 32], xmm2
	movdqu	xmm3, [rsi + 48]
	movdqu	[rdi + 48], xmm3
	movdqu	xmm4, [rsi + rdx - 64]
	movdqu	[rdi + rdx - 64], xmm4
	movdqu	xmm5, [rsi + rdx - 48]
	movdqu	[rdi + rdx - 48], xmm5
	movdqu	xmm6, [rsi + rdx - 32]
	movdqu	[rdi + rdx - 32], xmm6
	movdqu	xmm7, [rsi + rdx - 16]
	movdqu	[rdi + rdx - 16], xmm7
	jmp	.Lc_done
.Lc_129through256:
	movdqu	xmm0, [rsi]
	movdqu	[rdi], xmm0
	movdqu	xmm1, [rsi + 16]
	movdqu	[rdi + 16], xmm1
	movdqu	xmm2, [rsi + 32]
	movdqu	[rdi + 32], xmm2
	movdqu	xmm3, [rsi + 48]
	movdqu	[rdi + 48], xmm3
	movdqu	xmm4, [rsi + 64]
	movdqu	[rdi + 64], xmm4
	movdqu	xmm5, [rsi + 80]
	movdqu	[rdi + 80], xmm5
	movdqu	xmm6, [rsi + 96]
	movdqu	[rdi + 96], xmm6
	movdqu	xmm7, [rsi + 112]
	movdqu	[rdi + 112], xmm7
	movdqu	xmm8, [rsi + rdx - 128]
	movdqu	[rdi + rdx - 128], xmm8
	movdqu	xmm9, [rsi + rdx - 112]
	movdqu	[rdi + rdx - 112], xmm9
	movdqu	xmm10, [rsi + rdx - 96]
	movdqu	[rdi + rdx - 96], xmm10
	movdqu	xmm11, [rsi + rdx - 80]
	movdqu	[rdi + rdx - 80], xmm11
	movdqu	xmm12, [rsi + rdx - 64]
	movdqu	[rdi + rdx - 64], xmm12
	movdqu	xmm13, [rsi + rdx - 48]
	movdqu	[rdi + rdx - 48], xmm13
	movdqu	xmm14, [rsi + rdx - 32]
	movdqu	[rdi + rdx - 32], xmm14
	movdqu	xmm15, [rsi + rdx - 16]
	movdqu	[rdi + rdx - 16], xmm15
.Lc_done:
	xor	eax, eax
	xor	edx, edx
	ret

# memclr(dst rdi, n rsi).
sc_memclr:
	mov	rdx, rsi
	xor	eax, eax
	cmp	rdx, 2048
	jb	.Lz_tail
	cmp	byte ptr [rip + sc_erms], 0
	je	.Lz_tail
	mov	rcx, rdx
sc_memclr_rep:
	rep stosb
sc_memclr_rep_end:
	xor	edx, edx
	ret

sc_memclr_rep_fix:
	mov	rdx, rcx
	xor	eax, eax

.Lz_tail:
	test	rdx, rdx
	je	.Lz_done
	cmp	rdx, 2
	jbe	.Lz_1or2
	cmp	rdx, 4
	jbe	.Lz_3or4
	cmp	rdx, 8
	jb	.Lz_5through7
	je	.Lz_8
	cmp	rdx, 16
	jbe	.Lz_9through16
	pxor	xmm0, xmm0
	cmp	rdx, 32
	jbe	.Lz_17through32
	cmp	rdx, 64
	jbe	.Lz_33through64
	cmp	rdx, 128
	jbe	.Lz_65through128
	cmp	rdx, 256
	jbe	.Lz_129through256

.Lz_loop:
	movdqu	[rdi], xmm0
	movdqu	[rdi + 16], xmm0
	movdqu	[rdi + 32], xmm0
	movdqu	[rdi + 48], xmm0
	movdqu	[rdi + 64], xmm0
	movdqu	[rdi + 80], xmm0
	movdqu	[rdi + 96], xmm0
	movdqu	[rdi + 112], xmm0
	movdqu	[rdi + 128], xmm0
	movdqu	[rdi + 144], xmm0
	movdqu	[rdi + 160], xmm0
	movdqu	[rdi + 176], xmm0
	movdqu	[rdi + 192], xmm0
	movdqu	[rdi + 208], xmm0
	movdqu	[rdi + 224], xmm0
	movdqu	[rdi + 240], xmm0
	sub	rdx, 256
	add	rdi, 256
	cmp	rdx, 256
	jae	.Lz_loop
	jmp	.Lz_tail

.Lz_1or2:
	mov	[rdi], al
	mov	[rdi + rdx - 1], al
	jmp	.Lz_done
.Lz_3or4:
	mov	[rdi], ax
	mov	[rdi + rdx - 2], ax
	jmp	.Lz_done
.Lz_5through7:
	mov	[rdi], eax
	mov	[rdi + rdx - 4], eax
	jmp	.Lz_done
.Lz_8:
	# A separate case for 8 clears pointers atomically.
	mov	[rdi], rax
	jmp	.Lz_done
.Lz_9through16:
	mov	[rdi], rax
	mov	[rdi + rdx - 8], rax
	jmp	.Lz_done
.Lz_17through32:
	movdqu	[rdi], xmm0
	movdqu	[rdi + rdx - 16], xmm0
	jmp	.Lz_done
.Lz_33through64:
	movdqu	[rdi], xmm0
	movdqu	[rdi + 16], xmm0
	movdqu	[rdi + rdx - 32], xmm0
	movdqu	[rdi + rdx - 16], xmm0
	jmp	.Lz_done
.Lz_65through128:
	movdqu	[rdi], xmm0
	movdqu	[rdi + 16], xmm0
	movdqu	[rdi + 32], xmm0
	movdqu	[rdi + 48], xmm0
	movdqu	[rdi + rdx - 64], xmm0
	movdqu	[rdi + rdx - 48], xmm0
	movdqu	[rdi + rdx - 32], xmm0
	movdqu	[rdi + rdx - 16], xmm0
	jmp	.Lz_done
.Lz_129through256:
	movdqu	[rdi], xmm0
	movdqu	[rdi + 16], xmm0
	movdqu	[rdi + 32], xmm0
	movdqu	[rdi + 48], xmm0
	movdqu	[rdi + 64], xmm0
	movdqu	[rdi + 80], xmm0
	movdqu	[rdi + 96], xmm0
	movdqu	[rdi + 112], xmm0
	movdqu	[rdi + rdx - 128], xmm0
	movdqu	[rdi + rdx - 112], xmm0
	movdqu	[rdi + rdx - 96], xmm0
	movdqu	[rdi + rdx - 80], xmm0
	movdqu	[rdi + rdx - 64], xmm0
	movdqu	[rdi + rdx - 48], xmm0
	movdqu	[rdi + rdx - 32], xmm0
	movdqu	[rdi + rdx - 16], xmm0
.Lz_done:
	xor	eax, eax
	xor	edx, edx
	ret

# swapUint32(ptr rdi, new esi) returns the old value.
sc_swap32:
	mov	eax, esi
	xchg	[rdi], eax
	xor	edx, edx
	ret

# swapUint64(ptr rdi, new rsi) returns the old value.
sc_swap64:
	mov	rax, rsi
	xchg	[rdi], rax
	xor	edx, edx
	ret

# compareAndSwapUint32(ptr rdi, old esi, new edx) returns the previous value.
sc_cas32:
	mov	eax, esi
	lock cmpxchg [rdi], edx
	xor	edx, edx
	ret

# loadUint32(ptr rdi).
sc_load32:
	mov	eax, [rdi]
	xor	edx, edx
	ret

sc_end:

# The common fixup: return the fault address and the signal number.
sc_fix:
	mov	rax, r10
	mov	rdx, r11
	ret

# handler(sig edi, info rsi, ucontext rdx). Runs with the flags, mask, and
# stack of the action it replaced, and uses no stack itself except to reset
# a default action.
	.equ	SI_CODE, 0x08
	.equ	SI_ADDR, 0x10
	.equ	UC_R10, 0x38
	.equ	UC_R11, 0x40
	.equ	UC_RIP, 0xa8

sc_handler:
	# Only faults that the kernel raised (si_code > 0) are recoverable.
	cmp	dword ptr [rsi + SI_CODE], 0
	jle	.Lh_chain
	mov	rcx, [rdx + UC_RIP]
	lea	rax, [rip + sc_memcpy_rep]
	cmp	rcx, rax
	jb	1f
	lea	rax, [rip + sc_memcpy_rep_end]
	cmp	rcx, rax
	jae	1f
	lea	rax, [rip + sc_memcpy_rep_fix]
	jmp	.Lh_fault
1:
	lea	rax, [rip + sc_memclr_rep]
	cmp	rcx, rax
	jb	2f
	lea	rax, [rip + sc_memclr_rep_end]
	cmp	rcx, rax
	jae	2f
	lea	rax, [rip + sc_memclr_rep_fix]
	jmp	.Lh_fault
2:
	lea	rax, [rip + sc_begin]
	cmp	rcx, rax
	jb	.Lh_chain
	lea	rax, [rip + sc_end]
	cmp	rcx, rax
	jae	.Lh_chain
	lea	rax, [rip + sc_fix]

.Lh_fault:
	mov	[rdx + UC_RIP], rax
	mov	rax, [rsi + SI_ADDR]
	mov	[rdx + UC_R10], rax
	mov	eax, edi
	mov	[rdx + UC_R11], rax
	ret

.Lh_chain:
	# Jump to the previous handler with the kernel's arguments unchanged.
	mov	rax, [rip + sc_prev_bus]
	cmp	edi, 11
	cmove	rax, [rip + sc_prev_segv]
	cmp	rax, 1
	jbe	.Lh_default
	jmp	rax

.Lh_default:
	# The previous action was SIG_DFL or SIG_IGN: restore SIG_DFL and
	# return, so the faulting instruction runs again and the default action
	# ends the process, as it would have without this handler.
	sub	rsp, 40
	xor	eax, eax
	mov	[rsp], rax
	mov	[rsp + 8], rax
	mov	[rsp + 16], rax
	mov	[rsp + 24], rax
	mov	rsi, rsp
	xor	edx, edx
	mov	r10d, 8
	mov	eax, 13
	syscall
	add	rsp, 40
	ret

# The restorer of an action this code installs in place of SIG_DFL.
sc_restorer:
	mov	eax, 15
	syscall
	ud2

	.p2align 3
sc_prev_segv:
	.quad	0
sc_prev_bus:
	.quad	0
sc_erms:
	.byte	0
	.p2align 3
sc_size:
