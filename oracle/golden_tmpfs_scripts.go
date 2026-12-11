package main

// Scripts for the tmpfs golden step (golden_tmpfs.go). Each script starts
// with "newtf <total host memory>". Lines starting with # are comments.

import "strings"

var tmpfsScripts = []string{
	// Mount options and statfs.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mopts /t
tstat /t
tstatfs /t
umount /t
tmount /t size=1m,nr_inodes=100,mode=0700,uid=1000,gid=1000,huge=within_size,noswap
mopts /t
tstat /t
tstatfs /t
umount /t
tmount /t size=0
mopts /t
tstatfs /t
umount /t
tmount /t nr_blocks=16
mopts /t
tstatfs /t
umount /t
tmount /t nr_blocks=1k
mopts /t
umount /t
tmount /t size=50%
mopts /t
tstatfs /t
umount /t
tmount /t size=1k,size=3G
mopts /t
umount /t
tmount /t size=5000
mopts /t
umount /t
tmount /t huge=never
mopts /t
umount /t
tmount /t huge=advise,mode=1777
mopts /t
tstat /t
umount /t
tmount /t huge=always
mopts /t
umount /t
tmount /t nr_inodes=0
mopts /t
tstatfs /t
umount /t
tmount /t nr_inodes=2k
mopts /t
umount /t
tmount /t size=
tmount /t size=k
tmount /t size=abc
tmount /t size=-1
tmount /t size=16E
tmount /t size=18446744073709551615
tmount /t size=17179869184G
tmount /t nr_blocks=10%
tmount /t nr_blocks=x
tmount /t nr_inodes=5%
tmount /t nr_inodes=
tmount /t mode=999
tmount /t mode=
tmount /t uid=abc
tmount /t uid=4294967295
tmount /t uid=4294967296
tmount /t gid=x
tmount /t gid=4294967295
tmount /t huge=bogus
tmount /t bogus=1
tmount /t ,,size=8k,,
mopts /t
tstatfs /t
umount /t
tmount /t '' ro
open f /t/x creat|rdwr 0644
mkdir /t/d 0755
umount /t
newtf 0
mkdir /t 0755
tmount /t size=50%
tmount /t ''
mopts /t
tstatfs /t
umount /t
newtf 1048576
mkdir /t 0755
tmount /t ''
tstatfs /t
umount /t
`,
	// Creating files, regular file I/O, truncate, and fallocate.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
tick 1000
mkdir /t/d 0755
tstat /t/d
tstat /t
open f /t/d/a creat|rdwr 0644
tstat /t/d
write f hello
tfstat f
pread f 0 10
pread f 3 10
pread f 5 1
pread f 100 1
seek f 0 1
seek f 0 2
seek f 2 3
seek f 2 4
seek f -10 1
seek f 0 9
pwrite f 10 xy
pread f 0 20
tstat /t/d/a
rwflags f 0x8
rwflags f 0x6
read f 4
read f 100
tick 50
setstat /t/d/a size=3
tstat /t/d/a
pread f 0 20
setstat /t/d/a size=8192
tstat /t/d/a
rsum f 0 9000
mem
tstatfs /t
fallocate f 0 8192 4096
tstat /t/d/a
mem
tstatfs /t
fallocate f 0 100 10
tstat /t/d/a
fallocate f 0 0 18446744073709551615
fsetstat f size=1
tstat /t/d/a
mem
pwbytes f 4096 4096 a
rsum f 0 9000
mem
fsetstat f size=4097
rsum f 4090 100
pwbytes f 1 3 b
rsum f 0 10
fsetstat f size=0
mem
tstatfs /t
close f
open f /t/d/a wronly|append 0
write f abc
write f de
pwrite f 0 Z
tfstat f
open g /t/d/a rdonly 0
read g 100
close g
close f
open f /t/d/a rdwr|trunc 0
tfstat f
close f
open f /t/d/a creat|excl|rdwr 0644
open f /t/d/a creat|rdwr 0600
close f
open f /t/d creat|rdwr 0644
open f /t/d rdwr 0
open f /t/d rdonly|direct 0
open f /t/d/z creat|tmpfile|rdwr 0644
open f /t/d/a rdonly|exec 0
open f /t/d rdonly|exec 0
open f /t/d/a rdonly|directory 0
open f /t/d/a/ rdonly 0
open f /t/d/nope rdonly 0
open f /t/d/new/ creat|rdwr 0644
open f /t creat|rdonly 0
open f /t/ creat|rdonly 0
open f '' creat|excl|rdonly 0
fsize 10
open f /t/d/big creat|rdwr 0644
write f 0123456789abc
pwrite f 12 x
tfstat f
close f
fsize 18446744073709551615
mkdir /t/d 0755
mkdir /t/d/. 0755
mkdir /t/d/.. 0755
mknod /t/d/a 0100644
mknod /t/d/r 0100600
tstat /t/d/r
mknod /t/d/bad 0170000
mknod /t/d/nope/x 0100644
mknod /t/d/a/x 0100644
mkdir /t/d/0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345 0755
stat /t/d/0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345
open f /t/d/a rdwr 0
fdops f 0x5401
fdops f 0x40049409
mappedname f
close f
open f /t/d rdonly|directory 0
fdops f 0
tfstatfs f
close f
tstatfs /t
numfiles
`,
	// Symlinks, hard links, unlink, and rmdir.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mkdir /t/d 0755
open f /t/d/a creat|rdwr 0644
write f data
close f
symlink a /t/d/s
symlink /t/d /t/ds
symlink nowhere /t/d/dangling
readlink /t/d/s
readlink /t/d/a
tstat /t/d/s
tstat /t/d/s nofollow
tstat /t/ds/s
open f /t/d/s rdonly 0
read f 10
close f
open f /t/d/s rdonly|nofollow 0
open f /t/d/s rdonly|path|nofollow 0
close f
open f /t/d/dangling creat|rdwr 0644
tstat /t/d/nowhere
close f
open f /t/d/dangling creat|excl|rdwr 0644
tstatfs /t
symlink 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567 /t/d/l127
tstatfs /t
symlink 01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678 /t/d/l128
tstatfs /t
tstat /t/d/l128 nofollow
unlink /t/d/l128
tstatfs /t
link /t/d/a /t/d/a2
link /t/d/a /t/a3
tstat /t/d/a
tstat /t/a3
link /t/d /t/dd
link /t/d/a /t/d/a2
link /t/d/nope /t/d/x
unlink /t/d/a
tstat /t/d/a2
unlink /t/a3
tstat /t/d/a2
unlink /t/d
unlink /t/d/.
unlink /t/d/nope
unlink /t/d/a2/
rmdir /t/d
rmdir /t/d/.
rmdir /t/d/..
rmdir /t/d/a2
rmdir /t/d/nope
mkdir /t/e 0755
tstat /t
mkdir /t/e/f 0755
tstat /t/e
rmdir /t/e
rmdir /t/e/f
tstat /t/e
rmdir /t/e
tstat /t
cd /t/d
open g . rdonly|directory 0
dirents g
close g
cd /
tstatfs /t
open f /t/d/open creat|rdwr 0644
write f keep
unlink /t/d/open
tfstat f
pread f 0 10
pathname /t/d
fdpath f
mem
close f
mem
mkdir /t/gone 0755
cd /t/gone
rmdir /t/gone
open f newfile creat|rdwr 0644
mkdir sub 0755
symlink x sl
stat .
cd /
numfiles
`,
	// Rename, including RENAME_EXCHANGE and RENAME_NOREPLACE.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mkdir /t/a 0755
mkdir /t/b 0755
mkdir /t/a/sub 0755
open f /t/a/f creat|rdwr 0644
close f
open f /t/b/g creat|rdwr 0644
close f
tstat /t/a
tstat /t/b
rename2 /t/a/f /t/a/f
rename2 /t/a/f /t/b/f2
tstat /t/a
tstat /t/b/f2
rename2 /t/b/f2 /t/b/g noreplace
rename2 /t/b/f2 /t/b/g
tstat /t/b/g
tstatfs /t
rename2 /t/a/sub /t/b/sub
tstat /t/a
tstat /t/b
rename2 /t/b/sub /t/b/sub/x
rename2 /t/b /t/b/sub/y
rename2 /t/b/sub /t/b/.
rename2 /t/b/sub /t/b/.. noreplace
rename2 /t/b/nope /t/b/x
rename2 /t/b/g /t/b/x/
rename2 /t/b/g /t/b/x mustbedir
rename2 /t/b/g /t/b/x whiteout
rename2 /t/b/g /t/b/x noreplace exchange
rename2 /t/b/g /t/b/x exchange
mkdir /t/b/e 0755
mkdir /t/b/full 0755
mkdir /t/b/full/c 0755
rename2 /t/b/sub /t/b/full
rename2 /t/b/g /t/b/e
rename2 /t/b/sub /t/b/g
rename2 /t/b/sub /t/b/e
tstat /t/b
tstat /t/b/e
mkdir /t/x 0755
open f /t/x/file creat|rdwr 0644
write f xfile
close f
mkdir /t/y 0755
mkdir /t/y/dir 0755
tstat /t/x
tstat /t/y
rename2 /t/x/file /t/y/dir exchange
tstat /t/x
tstat /t/y
tstat /t/x/file
tstat /t/y/dir
open f /t/y/dir rdonly 0
read f 10
close f
rename2 /t/x/file /t/y/dir exchange
tstat /t/x
tstat /t/y
rename2 /t/y /t/y/dir exchange
rename2 /t/y/dir /t/y exchange
rename2 /t/x/file /t/y/dir/ exchange
rename2 /t/x/file /t/y/dir exchange mustbedir
open f /t/x/a creat|rdwr 0644
close f
rename2 /t/x/a /t/x/file exchange
tstat /t/x/a
rename2 /t/x/a /t/x/a exchange
tick 7
rename2 /t/x/a /t/x/b
tstat /t/x
tstat /t/x/b
mkdir /t/m 0755
tmount /t/m ''
rename2 /t/m /t/m2
rename2 /t/x/b /t/m/b
mkdir /t/m/q 0755
rename2 /t/m/q /t/q
umount /t/m
`,
	// Directory iteration offsets and seeks.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mkdir /t/d 0755
mknod /t/d/a 0100644
mknod /t/d/b 0100644
mkdir /t/d/c 0755
symlink a /t/d/e
mknod /t/d/f 010644
open g /t/d rdonly|directory 0
open h /t/d rdonly|directory 0
dirents g 1
dirents g 2
dirents h 4
mknod /t/d/g 0100644
unlink /t/d/b
dirents g
dirents h
dirents g
seek g 0 1
seek g 0 0
dirents g 3
seek g 3 0
dirents g
seek g 2 0
dirents g
seek g 100 0
dirents g
seek g 1 0
dirents g
seek g -1 0
seek g -1 1
seek g 0 2
seek g 4 1
dirents g
rmdir /t/d/c
dirents h
seek h 0 0
dirents h
tstat /t/d
close g
close h
open g /t rdonly|directory 0
dirents g
close g
open g /t/d/c rdonly|directory 0
mkdir /t/d/c 0755
open g /t/d/c rdonly|directory 0
dirents g
close g
`,
	// Extended attributes and POSIX ACLs.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
open f /t/a creat|rdwr 0644
listx /t/a 0
setx /t/a user.x hello 0
setx /t/a user.y - 0
getx /t/a user.x 100
getx /t/a user.x 0
getx /t/a user.x 2
getx /t/a user.y 10
getx /t/a user.z 10
listx /t/a 100
listx /t/a 3
setx /t/a user.x again 1
setx /t/a user.w again 2
setx /t/a user.x again 2
getx /t/a user.x 100
rmx /t/a user.y
rmx /t/a user.y
setx /t/a trusted.t tv 0
getx /t/a trusted.t 100
setx /t/a security.capability sc 0
setx /t/a security.selinux s 0
setx /t/a bogus.x v 0
getx /t/a bogus.x 10
rmx /t/a bogus.x
setx /t/a system.other v 0
getx /t/a system.other 10
listx /t/a 100
fxattr f user.q qv
xattr /t/a
as user
getx /t/a user.x 100
setx /t/a user.u v 0
listx /t/a 100
getx /t/a trusted.t 100
as root
chmod /t/a 0600
as user
getx /t/a user.x 100
rmx /t/a user.x
as root
acl /t/a access
setx /t/a system.posix_acl_access hex:0200000001000700ffffffff02000600e803000004000500ffffffff10000700ffffffff20000400ffffffff 0
tstat /t/a
acl /t/a access
listx /t/a 100
getx /t/a system.posix_acl_access 100
getx /t/a system.posix_acl_default 100
facl f
as user
open g /t/a rdwr 0
as root
close g
chmod /t/a 0640
acl /t/a access
tstat /t/a
setx /t/a system.posix_acl_access hex:0200000001000600ffffffff04000400ffffffff20000400ffffffff 0
acl /t/a access
tstat /t/a
setx /t/a system.posix_acl_access hex:0200000001000700ffffffff02000600e803000004000500ffffffff10000700ffffffff20000400ffffffff 0
rmx /t/a system.posix_acl_access
acl /t/a access
tstat /t/a
setx /t/a system.posix_acl_default hex:0200000001000700ffffffff04000500ffffffff20000500ffffffff 0
mkdir /t/d 01755
setx /t/d system.posix_acl_default hex:0200000001000700ffffffff02000600e803000004000500ffffffff10000500ffffffff20000000ffffffff 0
acl /t/d default
listx /t/d 100
getx /t/d system.posix_acl_default 100
open g /t/d/new creat|rdwr 0666
tstat /t/d/new
acl /t/d/new access
acl /t/d/new default
close g
mkdir /t/d/sub 0777
tstat /t/d/sub
acl /t/d/sub access
acl /t/d/sub default
symlink x /t/d/sl
tstat /t/d/sl nofollow
rmx /t/d system.posix_acl_default
acl /t/d default
rmx /t/d system.posix_acl_default
setx /t/a system.posix_acl_access hex:0100 0
setx /t/a system.posix_acl_bogus hex:0200000001000700ffffffff04000500ffffffff20000500ffffffff 0
close f
open f /t/a rdwr 0
write f clears
listx /t/a 100
close f
mkdir /t/g 02775
chown /t/g 0 55
tstat /t/g
mkdir /t/g/sub 0755
tstat /t/g/sub
open f /t/g/file creat|rdwr 0644
tstat /t/g/file
close f
`,
	// setstat permission rules and timestamps.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
chmod /t 01777
open f /t/root creat|rdwr 04755
close f
as user
open f /t/mine creat|rdwr 0644
close f
tstat /t/mine
tick 10
setstat /t/mine mode=0600
tstat /t/mine
setstat /t/root mode=0777
setstat /t/mine uid=0
setstat /t/mine gid=1000
setstat /t/mine gid=0
setstat /t/mine atime=now mtime=now
setstat /t/root atime=now
setstat /t/root atime=5 mtime=6
setstat /t/mine atime=5 mtime=6
tstat /t/mine
setstat /t/mine ctime=9
setstat /t/mine mask=800
setstat /t/mine size=10
tstat /t/mine
setstat /t/root size=10
unlink /t/root
rename2 /t/root /t/r2
as root
tick 10
setstat /t/root mode=06755
tstat /t/root
setstat /t/root uid=1000 gid=1000
tstat /t/root
setstat /t/root clearprivs
tstat /t/root
setstat /t/root mode=06755 clearprivs
tstat /t/root
setstat /t/root mode=02755
open f /t/root rdwr 0
write f w
tfstat f
close f
setstat /t/root ctime=42
tstat /t/root
setstat /t/root mtime=43 ctime=44 atime=45
tstat /t/root
setstat /t/root mask=0
setstat /t size=1
mknod /t/p 010644
setstat /t/p size=1
setstat /t/root size=4 needwrite
tstat /t/root
setstat /t/root uid=4294967295
setstat /t/root mode=0170777
tstat /t/root
mkdir /t/ro 0755
tmount /t/ro '' ro
setstat /t/ro mode=0700
umount /t/ro
tmount /t/ro '' noatime
open f /t/ro/x creat|rdwr 0644
write f abc
tick 100
pread f 0 3
tfstat f
close f
umount /t/ro
`,
	// Size limits and the inode limit.
	`newtf 8589934592
mkdir /t 0755
tmount /t size=16k,nr_inodes=6
tstatfs /t
open f /t/a creat|rdwr 0644
wbytes f 8192 a
tstatfs /t
mem
wbytes f 8192 b
tstatfs /t
wbytes f 1 c
pwbytes f 20000 1 d
tfstat f
fsetstat f size=4096
tstatfs /t
mem
open g /t/b creat|rdwr 0644
pwbytes g 0 20000 e
tfstat g
tstatfs /t
fallocate g 0 0 8192
fsetstat g size=0
fallocate g 0 0 20000
fallocate g 0 0 8192
tfstat g
tstatfs /t
symlink 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789 /t/l
fsetstat g size=0
symlink 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789 /t/l
tstatfs /t
mkdir /t/d1 0755
mknod /t/n1 0100644
mknod /t/n2 0100644
tstatfs /t
mknod /t/n3 0100644
mkdir /t/d2 0755
symlink x /t/s2
open h /t/h creat|rdwr 0644
link /t/a /t/a-link
tstatfs /t
unlink /t/n1
mknod /t/n3 0100644
tstatfs /t
close f
close g
unlink /t/a
unlink /t/b
unlink /t/a-link
mem
tstatfs /t
umount /t
mem
tmount /t size=8k
open f /t/a creat|rdwr 0644
pwbytes f 0 4096 a
pwbytes f 8192 4096 b
tfstat f
tstatfs /t
pwbytes f 4096 8192 c
rsum f 0 16384
tstatfs /t
close f
umount /t
mem
`,
	// memfd, seals, zero files, mappings, and Translate.
	`newtf 8589934592
mkdir /t 0755
tmount /t size=64k
memfd m /t mfd 1
ismemfd m
seals m
fdpath m
mappedname m
tfstat m
write m hello
addseals m 0x4
seals m
pwrite m 3 LOWORLD
pread m 0 20
fsetstat m size=100
fsetstat m size=2
tfstat m
addseals m 0x2
fsetstat m size=1
addseals m 0x8
write m x
pwrite m 0 y
addseals m 0x1
addseals m 0x10
seals m
close m
memfd m /t big 1
pwbytes m 0 4000 a
addseals m 0x4
pwbytes m 3000 2000 b
pwbytes m 4096 10 c
rsum m 0 5000
close m
memfd n /t noseal 0
seals n
addseals n 0x2
fdpath n
close n
zerofile z /t 8192
ismemfd z
tfstat z
fdpath z
mmap zm z ms0 0x100000 0x2000 0 1
translate zm 0 0x1000 0 0x2000
mem
munmap zm
close z
mem
memfd m /t mapped 1
pwbytes m 0 12288 q
mmap a m ms1 0x200000 0x3000 0 1
mmap b m ms2 0x300000 0x1000 0x2000 0
translate a 0x1000 0x2000 0 0x3000
translate a 0 0x1000 0 0x1000
translate a 0x3000 0x4000 0x3000 0x4000
translate a 0x2000 0x4000 0 0x4000
addseals m 0x8
fsetstat m size=4096
log
translate a 0x1000 0x2000 0x1000 0x2000
fsetstat m size=0
log
munmap a
addseals m 0x8
mmap c m ms3 0x400000 0x1000 0 1
mmap d m ms4 0x400000 0x1000 0 0
munmap b
munmap d
fsetstat m size=65536
mmap e m ms5 0x500000 0x10000 0 0
translate e 0 0x1000 0 0x10000
translate e 0x8000 0x9000 0 0x10000
mem
tstatfs /t
fsetstat m size=200000
translate e 0xf000 0x10000 0 0x10000
munmap e
close m
mem
memfd m /t full 1
fsetstat m size=131072
mmap f m ms6 0x600000 0x20000 0 1
translate f 0 0x1000 0 0x20000
tstatfs /t
translate f 0x10000 0x11000 0 0x20000
translate f 0x1f000 0x20000 0 0x20000
munmap f
close m
mem
tstatfs /t
`,
	// FIFOs, sockets, and device files.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mknod /t/p 010640
tstat /t/p
open r /t/p rdonly|nonblock 0
open w /t/p wronly|nonblock 0
write w piped
fstat r
read r 3
read r 10
read r 10
close w
read r 10
close r
open w /t/p wronly|nonblock 0
open x /t/p rdonly|exec 0
open x /t/p rdwr 0
write x yy
read x 2
close x
bindsock /t/sock ep1
tstat /t/sock
bep /t/sock
open s /t/sock rdwr 0
mknod /t/sock2 0140777
bep /t/sock2
bep /t/p
as user
bep /t/sock
as root
chmod /t/sock 0555
as user
bep /t/sock
as root
mknoddev /t/c 020644 1 3
mknoddev /t/blk 060600 8 1
tstat /t/c
tstat /t/blk
open c /t/c rdonly 0
open c /t/blk rdonly 0
open g /t rdonly|directory 0
dirents g
close g
mknoddev /t/wo1 020000 0 0
tstat /t/wo1
mknoddev /t/wo2 020000 0 0
tstat /t/wo1
tstat /t/wo2
mknoddev /t/notwo 020000 0 1
tstat /t/notwo
unlink /t/wo1
tstat /t/wo2
unlink /t/wo2
mknoddev /t/wo3 020000 0 0
tstat /t/wo3
tstatfs /t
umount /t
tstatfs /t
mem
`,
	// inotify events from tmpfs operations.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mkdir /t/d 0755
inotify i nonblock
iwatch i /t/d 0xfff
open f /t/d/a creat|rdwr 0644
iread i 4096
write f abc
setstat /t/d/a mode=0600
setx /t/d/a user.k v 0
rmx /t/d/a user.k
iread i 4096
link /t/d/a /t/d/b
rename2 /t/d/b /t/d/c
iread i 4096
mkdir /t/d/sub 0755
iwatch i /t/d/sub 0xfff
rename2 /t/d/c /t/d/sub exchange
iread i 4096
iwatch i /t/d/a 0xfff
unlink /t/d/a
iread i 4096
close f
iread i 4096
rmdir /t/d/c
iread i 4096
close i
`,
	// Release of a busy filesystem and its memory.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
mkdir /t/a 0755
mkdir /t/a/b 0755
open f /t/a/b/f creat|rdwr 0644
pwbytes f 0 10000 z
close f
symlink 01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789 /t/a/long
link /t/a/b/f /t/a/f2
mknoddev /t/wo 020000 0 0
mknoddev /t/a/wo 020000 0 0
mknod /t/a/p 010644
mem
tstatfs /t
umount /t
mem
tmount /t ''
open f /t/held creat|rdwr 0644
pwbytes f 0 5000 y
mem
umount /t detach
mem
pread f 4990 20
close f
mem
`,
	// The dev filesystem, which mounts a tmpfs.
	`newtf 8589934592
mkdir /dev 0755
devmount /dev
mopts /dev
tstat /dev
devfile /dev null 1 3 020666
devfile /dev net/tun 10 200 020666
devfile /dev null 1 3 020666
tstat /dev/null
tstat /dev/net
tstat /dev/net/tun
readlink /dev/fd
open d /dev rdonly|directory 0
dirents d
close d
open f /dev/null rdwr 0
tstatfs /dev
umount /dev
`,
	// TarUpperLayer (tar.go). Each directory creates its children in
	// ascending name order, the order the ttar command requires.
	`newtf 8589934592
mkdir /t 0755
tmount /t ''
ttar /t
tick 1500000000
mkdir /t/a 0750
open f /t/a/b creat|rdwr 0640
wbytes f 700 x
close f
setx /t/a/b user.k hex:00ff0a3d 0
setx /t/a/b user.e - 0
link /t/a/b /t/a/c
symlink target /t/a/d
mknod /t/a/e 010644
mknoddev /t/a/f 020644 1 3
mknoddev /t/a/g 060600 8 1
bindsock /t/a/h ep
setstat /t/a uid=3000000 gid=5
setx /t/a system.posix_acl_access hex:0200000001000700ffffffff02000600e803000004000500ffffffff10000700ffffffff20000400ffffffff 0
setx /t/a system.posix_acl_default hex:0200000001000700ffffffff04000500ffffffff20000500ffffffff 0
mkdir /t/` + strings.Repeat("l", 120) + ` 0755
open f /t/` + strings.Repeat("l", 120) + `/` + strings.Repeat("m", 90) + ` creat|rdwr 0600
close f
mkdir /t/` + strings.Repeat("l", 120) + `/` + strings.Repeat("n", 200) + ` 0755
symlink ` + strings.Repeat("s", 150) + ` /t/` + strings.Repeat("l", 120) + `/` + strings.Repeat("n", 200) + `/z
mkdir /t/u` + "\xc3\xa9" + ` 0755
setstat /t/u` + "\xc3\xa9" + ` mtime=-1700000000500000000
open f /t/v creat|rdwr 0644
close f
setstat /t/v mtime=7300000000000000000
mknoddev /t/w 020000 0 0
mknoddev /t/x 020000 0 0
ttar /t
umount /t
tmount /t '' tarns
ttar /t
tick 1
mkdir /t/a 0755
tick 250000000
open f /t/a/b creat|rdwr 0644
wbytes f 5 q
close f
open f /t/a/c creat|rdwr 0644
close f
setstat /t/a/c mtime=-1700000000500000000
mkdir /t/c 0755
setstat /t/c mtime=-1700000000000000000
open f /t/e creat|rdwr 0644
close f
setx /t/e user.bad hex:6100 0
ttar /t
mknoddev /t/f 020644 3000000 1
ttar /t
setx /t/f trusted.x y 0
ttar /t
umount /t
tmount /t '' tarns
mknoddev /t/.gvisor.filestore.s 020000 0 0
mknoddev /t/w 020000 0 0
mknoddev /t/x 060644 3000000 2097152
ttar /t
umount /t
`,
}
