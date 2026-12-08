package main

// Scripts for the loader golden step (golden_loader.go). Each script starts
// with "newld". Lines starting with # are comments.
//
// The static fixtures link one PT_LOAD segment at 0x400000 that covers the
// 4 KiB image, with code at 0x100. Header fields: e_type 10, e_machine 12,
// e_entry 18, e_phoff 20, e_phentsize 36, e_phnum 38. Program header 0 is
// at 40 (type 40, flags 44, off 48, vaddr 50, paddr 58, filesz 60, memsz
// 68, align 70); program header 1 would be at 78 (type 78, flags 7c, off
// 80, vaddr 88, paddr 90, filesz 98, memsz a0, align a8).

var loaderScripts = []string{
	// Every amd64 fixture, and the state each load leaves.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf prog static_amd64
put /t/prog prog 0755
load /t/prog argv=prog,a,b env=HOME=/,X=1
vmas
maps
auxv
stack
mminfo
mem 400100 30
mem 400200 8
open w /t/prog wronly 0
load /t/prog
mminfo
load /t/prog seed=5
mminfo
elf at at_amd64
put /t/at at 0755
load /t/at
vmas
elf pie dyn_amd64
put /t/pie pie 0755
load /t/pie argv=pie
vmas
maps
auxv
mminfo
elf cat cat_amd64
put /t/cat cat 0755
load /t/cat argv=cat,/t/prog
auxv
elf write write_amd64
put /t/write write 0755
load /t/write
vmas
elf http http_amd64
put /t/http http 0755
load /t/http
vmas
elf fork fork_amd64
put /t/fork fork 0755
load /t/fork
elf averyveryverylongname static_amd64
put /t/averyveryverylongname averyveryverylongname 0755
load /t/averyveryverylongname
dropmm
vmas
`,
	// arm64 images stop at the host check; other architectures and types
	// stop at the header.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf a1 static_arm64
put /t/a1 a1 0755
load /t/a1
elf a2 dyn_arm64
put /t/a2 a2 0755
load /t/a2
elf a3 shared_arm64
put /t/a3 a3 0755
load /t/a3
elf a4 cat_arm64
put /t/a4 a4 0755
load /t/a4
elf a5 write_arm64
put /t/a5 a5 0755
load /t/a5
elf a6 http_arm64
put /t/a6 a6 0755
load /t/a6
elf a7 fork_arm64
put /t/a7 a7 0755
load /t/a7
elf a8 at_arm64
put /t/a8 a8 0755
load /t/a8
`,
	// Malformed headers.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf b static_amd64 4:u8:1
put /t/b b 0755
load /t/b
elf b static_amd64 5:u8:2
put /t/b b 0755
load /t/b
elf b static_amd64 6:u8:0
put /t/b b 0755
load /t/b
elf b static_amd64 7:u8:9
put /t/b b 0755
load /t/b
elf b static_amd64 12:u16:3
put /t/b b 0755
load /t/b
elf b static_amd64 10:u16:1
put /t/b b 0755
load /t/b
elf b static_amd64 10:u16:4
put /t/b b 0755
load /t/b
elf b static_amd64 36:u16:20
put /t/b b 0755
load /t/b
elf b static_amd64 38:u16:0
put /t/b b 0755
load /t/b
elf b static_amd64 38:u16:49
put /t/b b 0755
load /t/b
elf b static_amd64 38:u16:4a
put /t/b b 0755
load /t/b
elf b static_amd64 20:u64:8000000000000000
put /t/b b 0755
load /t/b
elf b static_amd64 20:u64:7fffffffffffffff
put /t/b b 0755
load /t/b
elf b static_amd64 20:u64:2000
put /t/b b 0755
load /t/b
elf b static_amd64 20:u64:fe0
put /t/b b 0755
load /t/b
elf b static_amd64 len:3
put /t/b b 0755
load /t/b
elf b static_amd64 len:0
put /t/b b 0755
load /t/b
elf b static_amd64 len:30
put /t/b b 0755
load /t/b
elf b static_amd64 len:10
put /t/b b 0755
load /t/b
elf b static_amd64 0:u8:7e
put /t/b b 0755
load /t/b
elf b static_amd64 3:u8:0
put /t/b b 0755
load /t/b
`,
	// Malformed and unusual segments.
	`newld
vdso
mkdir /t 0755
tmount /t ''
# Out-of-order PT_LOAD segments.
elf s static_amd64 38:u16:2 78:u32:1 7c:u32:4 88:u64:200000 98:u64:1000 a0:u64:1000 a8:u64:1000
put /t/s s 0755
load /t/s
# A PT_LOAD size that overflows.
elf s static_amd64 68:u64:ffffffffffffffff
put /t/s s 0755
load /t/s
# A file offset that is not congruent to the address.
elf s static_amd64 48:u64:10
put /t/s s 0755
load /t/s
# A segment past the end of the file.
elf s static_amd64 48:u64:3000
put /t/s s 0755
load /t/s
# A bss: memsz past filesz zeroes the rest of the page and maps more.
elf s static_amd64 60:u64:110 68:u64:3000
put /t/s s 0755
load /t/s
vmas
mem 400100 20
mem 401ff0 20
# A bss in an executable segment.
elf s static_amd64 60:u64:110 68:u64:3800 44:u32:7
put /t/s s 0755
load /t/s
vmas
# Two segments in one page share its permissions.
elf s static_amd64 38:u16:2 60:u64:800 68:u64:800 78:u32:1 7c:u32:6 80:u64:800 88:u64:400800 90:u64:400800 98:u64:800 a0:u64:800 a8:u64:1000
put /t/s s 0755
load /t/s
vmas
maps
# A zero-size segment is skipped.
elf s static_amd64 38:u16:2 78:u32:1 7c:u32:6 88:u64:500000 a8:u64:1000
put /t/s s 0755
load /t/s
vmas
# A segment that ends in the middle of a page past the file.
elf s static_amd64 60:u64:800 68:u64:801
put /t/s s 0755
load /t/s
mem 400800 8
# Unaligned segment addresses.
elf s static_amd64 50:u64:400010 58:u64:400010 48:u64:10
put /t/s s 0755
load /t/s
vmas
# A PIE with a segment at a high offset.
elf s dyn_amd64 38:u16:2 78:u32:1 7c:u32:6 80:u64:0 88:u64:100000 98:u64:1000 a0:u64:1000 a8:u64:1000
put /t/s s 0755
load /t/s
vmas
# A PIE whose segments do not start at 0.
elf s dyn_amd64 50:u64:200000 58:u64:200000 18:u64:200100
put /t/s s 0755
load /t/s
vmas
mminfo
# An entry point that overflows with the load offset.
elf s dyn_amd64 18:u64:ffffffffffffff00
put /t/s s 0755
load /t/s
# Other program header types are ignored.
elf s static_amd64 38:u16:3 78:u32:6 b0:u32:7 e8:u32:6474e551
put /t/s s 0755
load /t/s
auxv
`,
	// Interpreters.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf ld dyn_amd64
put /t/ld.so ld 0755
elf main static_amd64 38:u16:2 78:u32:3 7c:u32:4 80:u64:f00 88:u64:400f00 98:u64:9 a0:u64:9 a8:u64:1 f00:str:/t/ld.so
put /t/main main 0755
load /t/main argv=main
vmas
auxv
mminfo
stack
# A PIE with an interpreter.
elf pmain dyn_amd64 38:u16:2 78:u32:3 7c:u32:4 80:u64:f00 88:u64:f00 98:u64:9 a0:u64:9 a8:u64:1 f00:str:/t/ld.so
put /t/pmain pmain 0755
load /t/pmain
vmas
auxv
# A relative interpreter, from the working directory.
elf rel static_amd64 38:u16:2 78:u32:3 7c:u32:4 80:u64:f00 98:u64:6 a0:u64:6 f00:str:ld.so
put /t/rel rel 0755
load /t/rel
cd /t
load /t/rel
cd /
# Interpreters that fail.
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:7 f00:str:/t/nope
put /t/i i 0755
load /t/i
put /t/ldscript ld 0755
putscript /t/ldscript 0755 #!/t/prog
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:d f00:str:/t/ldscript
put /t/i i 0755
load /t/i
elf ldarm dyn_arm64
put /t/ldarm ldarm 0755
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:b f00:str:/t/ldarm
put /t/i i 0755
load /t/i
put /t/ldmain main 0755
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:b f00:str:/t/ldmain
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:8 f00:str:/t/ld.so
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:2
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:1
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:1001
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:8000000000000000 98:u64:9
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:ffc 98:u64:9
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:9 f00:str:/t/ld.so f05:u8:0
put /t/i i 0755
load /t/i
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:3 f00:str:/t
put /t/i i 0755
load /t/i
put /t/ldro ld 0644
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:9 f00:str:/t/ldro
put /t/i i 0755
load /t/i
symlink ld.so /t/ldlink
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:b f00:str:/t/ldlink
put /t/i i 0755
load /t/i nofinal
elf bad static_amd64 4:u8:1
put /t/ldbad bad 0755
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:b f00:str:/t/ldbad
put /t/i i 0755
load /t/i
elf ldbig dyn_amd64 68:u64:ffffffffffff0000
put /t/ldbig ldbig 0755
elf i static_amd64 38:u16:2 78:u32:3 80:u64:f00 98:u64:b f00:str:/t/ldbig
put /t/i i 0755
load /t/i
`,
	// Interpreter scripts.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf prog static_amd64
put /t/prog prog 0755
putscript /t/s1 0755 #!/t/prog
load /t/s1 argv=s1,x
putscript /t/s2 0755 #!\t /t/prog \t arg one\t two \nrest
load /t/s2 argv=s2,x
load /t/s2 argv=
putscript /t/s3 0755 #!/t/s1
load /t/s3
putscript /t/loop 0755 #!/t/loop
load /t/loop
putscript /t/l1 0755 #!/t/l2
putscript /t/l2 0755 #!/t/l3
putscript /t/l3 0755 #!/t/l4
putscript /t/l4 0755 #!/t/l5
putscript /t/l5 0755 #!/t/prog
load /t/l1
putscript /t/l0 0755 #!/t/l1
load /t/l0
putscript /t/empty 0755 #!
load /t/empty
putscript /t/blank 0755 #!\t \n/t/prog
load /t/blank
putlong /t/long 0755 /t/prog 200
load /t/long
putlong /t/long2 0755 /t/prog 130
load /t/long2
putscript /t/short 0755 #!a
load /t/short
cd /t
putscript /t/a 0755 #!/t/prog
load /t/short
load short
cd /
load /t/s1 cloexec
putscript /t/missing 0755 #!/t/nope
load /t/missing
putscript /t/noexec 0755 #!/t/text
putscript /t/text 0644 text
load /t/noexec
load /t/text
putscript /t/notelf 0755 \x7fELX
load /t/notelf
putscript /t/zero 0755
load /t/zero
putscript /t/one 0755 #
load /t/one
`,
	// Paths, files, and permissions.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf prog static_amd64
put /t/prog prog 0755
load ''
load /t/none
load /t
load /t/prog/x
cd /t
load prog
load ./prog argv=x
cd /
symlink prog /t/link
load /t/link
load /t/link nofinal
symlink /t/link /t/link2
load /t/link2
open f /t/prog rdonly 0
load /ignored fd=f
mkdir /t/d 0755
open dfd /t/d rdonly|directory 0
load /t/d fd=dfd
put /t/ro prog 0644
load /t/ro
put /t/x prog 0111
load /t/x
put /t/sticky prog 1755
load /t/sticky
mkdir /t/ne 0755
tmount /t/ne '' noexec
put /t/ne/prog prog 0755
load /t/ne/prog
mknod /t/fifo 010755
load /t/fifo
`,
	// Credentials, dumpability, and privilege changes.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf prog static_amd64
put /t/prog prog 0755
put /t/exonly prog 0711
put /t/suid prog 4755
put /t/sgid prog 2755
put /t/sugid prog 6755
chown /t/suid 0 0
as user
load /t/prog
load /t/exonly
load /t/suid
auxv
load /t/suid nosuid
load /t/suid nnp
load /t/suid stoppriv
load /t/sgid
load /t/sugid
as root
chown /t/suid 1000 1000
chown /t/exonly 1000 1000
load /t/suid
load /t/exonly
as user
load /t/exonly
load /t/suid
as root
`,
	// Stack and address space limits.
	`newld
vdso
mkdir /t 0755
tmount /t ''
elf prog static_amd64
put /t/prog prog 0755
rlimit stack ffffffffffffffff
load /t/prog
mminfo
vmas
rlimit stack 20000
load /t/prog
mminfo
load /t/prog env=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
rlimit stack 1000
load /t/prog
rlimit stack 0
load /t/prog
rlimit stack 800000
rlimit as 1000
load /t/prog
rlimit as 3000
load /t/prog
rlimit as 100000000
elf pie dyn_amd64
put /t/pie pie 0755
load /t/pie
vmas
`,
}
