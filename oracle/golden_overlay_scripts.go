package main

import "strings"

// Scripts for the overlay golden step (golden_overlay.go). Each script starts
// with "newov <total host memory>". Lines starting with # are comments.

// overlayLayers mounts four tmpfs filesystems for overlay layers.
const overlayLayers = `mkdir /lower 0755
mkdir /lower2 0755
mkdir /upper 0755
mkdir /work 0755
mkdir /vt 0755
mkdir /m 0755
tmount /lower ''
tmount /lower2 ''
tmount /upper ''
tmount /work ''
`

var overlayLongName = strings.Repeat("n", 300)

var overlayScripts = []string{
	// Mount options and their errors.
	`newov 8589934592
` + overlayLayers + `
omount /m ''
omount /m lowerdir=/lower
omount /m lowerdir=/lower:/lower2
mopts /m
tstat /m
stat /m
tstatfs /m
statfs /m
ostate /m
oupper /m
open f /m/x creat|rdwr 0644
mkdir /m/d 0755
umount /m
omount /m lowerdir=/lower,upperdir=/upper,workdir=/work
tstat /work/work
mopts /m
tstat /m
tstatfs /m
ostate /m
oupper /m
listx /upper 100
osync /m
umount /m
omount /m lowerdir=/lower,upperdir=/upper
umount /m
omount /m lowerdir=lower,upperdir=/upper
omount /m lowerdir=/lower,upperdir=upper
omount /m lowerdir=/lower,workdir=w,upperdir=/upper
omount /m lowerdir=/nope,upperdir=/upper
omount /m lowerdir=/lower,upperdir=/nope
omount /m lowerdir=/lower,upperdir=
omount /m lowerdir=/lower,upperdir=/upper,workdir=
omount /m lowerdir=/lower,upperdir=/vt
omount /m lowerdir=/lower::/lower2
omount /m lowerdir=,upperdir=/upper
omount /m lowerdir=/lower,upperdir=/upper,bogus=1
omount /m lowerdir=/lower,upperdir=/upper,index=on
omount /m lowerdir=/lower,upperdir=/upper,metacopy=yes
omount /m lowerdir=/lower,upperdir=/upper,redirect_dir=on
omount /m lowerdir=/lower,upperdir=/upper,xino=on
omount /m lowerdir=/lower,upperdir=/upper,volatile=1
omount /m lowerdir=/lower,upperdir=/upper,index=off,metacopy=off,redirect_dir=nofollow,xino=auto,volatile
umount /m
omount /m lowerdir=/lower,upperdir=/upper,redirect_dir=off,xino=off
umount /m
omount /m lowerdir=/lower,upperdir=/upper,userxattr=1
omount /m lowerdir=/lower,upperdir=/upper,userxattr
mopts /m
mkdir /m/ux 0755
umount /m
omount /m upperdir=/upper
omount /m lowerdir=/lower,upperdir=/upper ro
open f /m/y creat|rdwr 0644
mkdir /m/y 0755
umount /m
oimount /m - /lower
oimount /m - /lower,/lower2
tstat /m
umount /m
oimount /m /upper /lower scratch
tstat /m
umount /m
oimount /m - /lower,/lower2 scratch
oimount /m /upper /lower dirdev=8:3
tstat /m
mkdir /m/dd 0755
tstat /m/dd
open f /m/dd/f creat|rdwr 0644
write f abc
pread f 0 10
pwrite f 1 xy
read f 10
close f
umount /m
mkdir /m2 0755
mkdir /m3 0755
omount /m lowerdir=/lower:/lower2
omount /m2 lowerdir=/m,upperdir=/upper
tstat /m2
mopts /m2
omount /m3 lowerdir=/m2:/lower
omount /m3 lowerdir=/lower,upperdir=/m
umount /m2
umount /m
mknoddev /lower2/wo 020000 0 0
omount /m lowerdir=/lower2/wo:/lower
oimount /m - /lower2/wo,/lower
oimount /m /lower2/wo /lower
`,

	// Lookups through each layer.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower2/d 0755
open f /lower2/d/b creat|rdwr 0644
write f bottom
close f
open f /lower2/shadow creat|rdwr 0644
write f lower2-shadow
close f
mkdir /lower2/dironly 0700
open f /lower2/d/hidden creat|rdwr 0600
close f
mkdir /lower2/notdir 0755
mkdir /lower2/opq 0755
open f /lower2/opq/deep creat|rdwr 0644
close f
mkdir /lower/d 0755
open f /lower/d/a creat|rdwr 0644
write f middle
close f
open f /lower/shadow creat|rdwr 0640
write f lower-shadow
close f
symlink d/a /lower/sl
symlink nowhere /lower/dangling
mknoddev /lower/d/hidden 020000 0 0
mknoddev /lower/cdev 020644 1 3
mknoddev /lower/bdev 060644 7 1
mknod /lower/fifo 010644
bindsock /lower/sock ep1
setstat /lower/shadow uid=7 gid=8
mkdir /lower/opq 0755
setx /lower/opq trusted.overlay.opaque y 0
open f /lower/opq/mid creat|rdwr 0644
close f
link /lower/d/a /lower/hard
mkdir /upper/d 0755
open f /upper/d/c creat|rdwr 0644
write f upper
close f
open f /upper/notdir creat|rdwr 0644
close f
omount /m lowerdir=/lower:/lower2,upperdir=/upper,workdir=/work
tstat /m/d
tstat /m/d/a
tstat /m/d/b
tstat /m/d/c
tstat /m/d/hidden
tstat /m/shadow
tstat /m/sl
tstat /m/sl nofollow
readlink /m/sl
readlink /m/d
tstat /m/dangling
tstat /m/dangling nofollow
tstat /m/cdev
tstat /m/bdev
tstat /m/fifo
tstat /m/sock
bep /m/sock
bep /m/d/a
tstat /m/opq
tstat /m/opq/mid
tstat /m/opq/deep
tstat /m/notdir
tstat /m/dironly
tstat /m/hard
tstat /m/nope
tstat /m/d/a/x
tstat /m/d/a/
tstat /m/` + overlayLongName + `
tstat /m/d/..
tstat /m/d/../d/./a
tstat /m/..
tstatx /m/d/a 7ff
tstatx /m/d/a 0
tstatx /m/d 7ff
ostate /m
ostate /m/d
ostate /m/d/a
ostate /m/d/c
ostate /m/sl
open f /m/d rdonly|directory 0
dirents f
fstat f
tfstat f
fstatx f 3
fsync f
close f
open f /m rdonly 0
dirents f
close f
open f /m/d/a rdonly 0
read f 100
seek f 0 0
read f 3
fstat f
tfstat f
fstatx f 7ff
fstatx f 0
tfstatfs f
fready f
fsync f
fdops f 0
fdpath f
mappedname f
close f
open f /m/shadow rdonly 0
read f 100
close f
open f /m/d/a rdonly|directory 0
open f /m/d wronly 0
open f /m/d rdonly|direct 0
open f /m/d creat|rdonly 0
open f /m/d/ creat|rdwr 0644
open f /m/nope/x rdonly 0
open f /m/d/a/ rdonly 0
open f /m/fifo rdonly|nonblock 0
close f
open f /m/cdev rdonly 0
open f /m/sl rdonly 0
read f 100
close f
open f /m/sl rdonly|nofollow 0
open f /m/sl creat|excl|rdwr 0644
open f /m/dangling creat|rdwr 0644
tstat /lower/nowhere
tstat /upper/nowhere
close f
open f '' rdonly 0
close f
access /m/d/a 4
access /m/d/a 2
access /m/cdev 2
access /m/fifo 2
access /m/sock 2
access /m/fifo 4
pathname /m/d/a
as user
tstat /m/dironly/x
access /m/d/a 2
open f /m/d/a rdwr 0
as root
statfs /m/d
tstatfs /m/d/a
xattr /m/d/a
numfiles
umount /m
numfiles
`,

	// Copy-up on write, setstat, and xattr.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower/d 0755
open f /lower/d/a creat|rdwr 0644
write f hello-lower
close f
setx /lower/d/a user.k vv 0
setx /lower/d/a trusted.overlay.redirect x 0
setx /lower/d/a security.capability hex:0000000200000000000000000000000000000000 0
setstat /lower/d/a atime=11 mtime=22
open f /lower/d/b creat|rdwr 04755
write f setuid
close f
open f /lower/d/c creat|rdwr 0644
close f
open f /lower/d/e creat|rdwr 0644
close f
open f /lower/d/t creat|rdwr 0644
write f truncate-me
close f
mkdir /lower/d/sub 02775
setstat /lower/d/sub gid=9
open f /lower/d/sub/x creat|rdwr 0644
write f inner
close f
symlink target /lower/sl
mknoddev /lower/cdev 020600 1 5
mknod /lower/fifo 010644
mkdir /lower/x 0755
mkdir /lower/x/y 0755
open f /lower/x/y/z creat|rdwr 0640
write f deep
close f
tick 1000
omount /m lowerdir=/lower,upperdir=/upper
open f /m/d/a rdonly 0
tfstat f
open g /m/d/a rdwr 0
ostate /m/d/a
ostate /m/d
tstat /upper/d
tstat /upper/d/a
listx /upper/d/a 200
getx /upper/d/a user.k 10
getx /upper/d/a trusted.overlay.redirect 10
listx /m/d/a 200
read f 100
write g XYZ
pread f 0 100
tfstat f
tfstat g
tstat /m/d/a
tstat /lower/d/a
fstatx g 7ff
fsetstat g size=4
pread f 0 100
fsetstat g mode=0600
tstat /m/d/a
fallocate g 0 0 8192
tstat /m/d/a
fdops g 0
fsync g
fready g
fsetfl g 400
fsetfl g 0
close f
fclose g
setstat /m/d/c mode=0600
ostate /m/d/c
tstat /m/d/c
tstat /upper/d/c
setstat /m/d/e uid=0 gid=0
ostate /m/d/e
setstat /m/d/e uid=5 gid=6
ostate /m/d/e
tstat /m/d/e
setstat /m/d/e size=3 atime=100 mtime=200
tstat /m/d/e
setstat /m/d/b uid=3
tstat /m/d/b
tstat /upper/d/b
open f /m/d/b rdwr 0
write f x
tfstat f
close f
open f /m/d/t rdwr|trunc 0
tstat /upper/d/t
read f 10
close f
setstat /m/d/sub mode=0700
tstat /m/d/sub
tstat /upper/d/sub
getx /upper/d/sub trusted.overlay.opaque 10
tstat /m/d/sub/x
setstat /m/sl uid=4 nofollow
tstat /upper/sl nofollow
readlink /upper/sl
setstat /m/cdev mode=0644
tstat /upper/cdev
setstat /m/fifo mode=0600
ostate /m/fifo
open f /m/x/y/z wronly 0
tstat /upper/x
tstat /upper/x/y
tstat /upper/x/y/z
close f
setx /m/d/e user.x v 0
getx /m/d/e user.x 10
getx /m/d/e user.x 0
getx /m/d/e user.nope 10
listx /m/d/e 200
rmx /m/d/e user.x
listx /m/d/e 200
rmx /m/d/e user.x
setx /m/d/e trusted.overlay.foo v 0
getx /m/d/e trusted.overlay.opaque 10
rmx /m/d/e trusted.overlay.opaque
setx /m/d/sub/x trusted.t v 0
listx /m/d/sub/x 200
as user
listx /m/d/sub/x 200
setx /m/d/sub/x user.u v 0
as root
acl /m/d/a access
acl /m/d default
acl /m/d/sub default
setx /m/d/sub system.posix_acl_default hex:02000000010007000000000004000500000000002000050000000000 0
acl /m/d/sub default
open f /m/d/sub/newfile creat|rdwr 0666
tstat /m/d/sub/newfile
acl /m/d/sub/newfile access
close f
rmx /m/d/sub system.posix_acl_default
acl /m/d/sub default
rmx /m/d/c system.posix_acl_access
setx /m/d/c system.posix_acl_access hex:0200000001000600ffffffff02000400e803000004000400ffffffff10000400ffffffff20000000ffffffff 0
acl /m/d/c access
tstat /m/d/c
open f /m/d/c rdonly 0
facl f
fxattr f user.q w
facl2 f
close f
open f /m/d/sub/x rdonly 0
facl f
close f
open f /lower/d/sub/x rdonly 0
close f
mem
umount /m
`,

	// Unlink, rmdir, and rename leave whiteouts; mkdir over one is opaque.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower/d 0755
open f /lower/d/a creat|rdwr 0644
close f
open f /lower/d/b creat|rdwr 0644
write f bee
close f
mkdir /lower/e 0755
open f /lower/e/x creat|rdwr 0644
close f
mkdir /lower/e/sub 0755
open f /lower/f creat|rdwr 0644
close f
mkdir /lower/g 0755
mkdir /lower/h 0755
open f /lower/h/in creat|rdwr 0644
close f
open f /lower/swap1 creat|rdwr 0644
write f one
close f
mkdir /lower/swap2 0755
open f /lower/swap2/s creat|rdwr 0644
close f
mkdir /lower/sticky 01777
setstat /lower/sticky uid=1000
open f /lower/sticky/root creat|rdwr 0644
close f
open f /upper/u creat|rdwr 0644
close f
mkdir /upper/ud 0755
open f /upper/ud/in creat|rdwr 0644
close f
mkdir /upper/ue 0755
omount /m lowerdir=/lower,upperdir=/upper
unlink /m/f
tstat /upper/f
tstat /m/f
open f /m rdonly 0
dirents f
close f
open f /m/f creat|rdwr 0644
tstat /upper/f
ostate /m/f
close f
unlink /m/u
tstat /upper/u
rmdir /m/g
tstat /upper/g
tstat /m/g
mkdir /m/g 0700
getx /upper/g trusted.overlay.opaque 10
open f /m/g rdonly 0
dirents f
close f
rmdir /m/e
unlink /m/e/x
rmdir /m/e/sub
rmdir /m/e
tstat /upper/e
mkdir /m/e 0755
getx /upper/e trusted.overlay.opaque 10
tstat /m/e/x
rmdir /m/ue
tstat /upper/ue
rmdir /m/ud
unlink /m/ud/in
rmdir /m/ud
tstat /upper/ud
mkdir /m/newdir 0755
getx /upper/newdir trusted.overlay.opaque 10
rename /m/d/a /m/d/a2
tstat /upper/d/a
tstat /upper/d/a2
open f /upper/d rdonly 0
dirents f
close f
rename /m/d /m/d2
tstat /upper/d
tstat /upper/d2
getx /upper/d2 trusted.overlay.opaque 10
open f /m/d2 rdonly 0
dirents f
close f
tstat /m/d2/b
tstat /upper/d2/b
rename /m/h /m/e
open f /m/e rdonly 0
dirents f
close f
rename /m/newdir /m/g
rename /m/d2 /m/d2/x
rename /m/d2 /m/f
rename /m/f /m/d2
rename /m/f /m/e
rename /m/f /m/f
rename /m/f /m/f2 noreplace
rename /m/f2 /m/d2/b noreplace
rename2 /m/f2 /m/d2/b whiteout
rename2 /m/f2 /m/d2/b noreplace exchange
rename2 /m/f2 /m/nope exchange
rename2 /m/swap1 /m/swap2 exchange
tstat /m/swap1
tstat /m/swap2
tstat /m/swap1/s
open f /m/swap2 rdonly 0
read f 10
close f
tstat /upper/swap1
getx /upper/swap1 trusted.overlay.opaque 10
rename2 /m/swap1 /m/swap1/s exchange
rename /m/. /m/z
rename /m/f2 /m/.
rename /m/f2 /m/.. noreplace
rename /m/f2 /m/` + overlayLongName + `
unlink /m/d2
unlink /m/.
rmdir /m/f2
rmdir /m/.
rmdir /m/..
rmdir /m/nope
unlink /m/f2/
unlink /m/d2/
unlink /m/nope/
mknoddev /m/w 020000 0 0
mknoddev /m/c 020644 1 3
tstat /m/c
link /m/d2/b /m/blink
tstat /m/blink
tstat /upper/blink
tstat /upper/d2/b
link /m/d2 /m/dl
link /m/d2/b /m/f2
link /m/d2/b /vt/x
symlink tgt /m/sl2
readlink /m/sl2
symlink tgt /m/sl2
unlink /m/sl2
symlink tgt2 /m/sl2
readlink /m/sl2
mkdir /m/d2 0755
mkdir /m/. 0755
mkdir /m/` + overlayLongName + ` 0755
mknod /m/fifo2 010644
tstat /m/fifo2
rename /m/fifo2 /m/f
tstat /upper/fifo2
as user
unlink /m/sticky/root
rename /m/sticky/root /m/sticky/r2
as root
open f /m rdonly 0
dirents f
close f
open f /upper rdonly 0
dirents f
close f
umount /m
`,

	// Readdir merging and offsets.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower2/d 0755
open f /lower2/d/z1 creat|rdwr 0644
close f
open f /lower2/d/z2 creat|rdwr 0644
close f
open f /lower2/d/dup creat|rdwr 0644
close f
mknoddev /lower2/d/realdev 020644 4 4
mkdir /lower/d 0755
open f /lower/d/y1 creat|rdwr 0644
close f
mkdir /lower/d/dup 0755
mknoddev /lower/d/z2 020000 0 0
mkdir /upper/d 0755
open f /upper/d/x1 creat|rdwr 0644
close f
symlink dup /upper/d/dup
mkdir /upper/e 0755
open f /upper/e/only creat|rdwr 0644
close f
omount /m lowerdir=/lower:/lower2,upperdir=/upper
open f /m/d rdonly 0
dirents f 3
dirents f
dirents f
seek f 0 0
dirents f
seek f 2 0
dirents f
seek f 1 0
seek f 1 1
dirents f 1
seek f -5 0
seek f -100 1
seek f 0 2
seek f 0 1
open g /m/d/new creat|rdwr 0644
close g
dirents f
seek f 0 0
dirents f
seek f 0 1
dirents f
open h /m/d rdonly 0
dirents h
unlink /m/d/y1
dirents h
seek h 0 0
dirents h
close h
fdops f 0
fsync f
fstat f
fstatx f 7ff
tfstatfs f
read f 10
pread f 0 10
write f x
fallocate f 0 0 10
fsetstat f mode=0700
tstat /m/d
fsetstat f uid=0
fxattr f user.dirx 1
close f
open f /m/e rdonly 0
dirents f
close f
open f /m rdonly 0
dirents f
close f
rmdir /m/d
umount /m
`,

	// Memory mappings of lower files survive copy-up.
	`newov 8589934592
` + overlayLayers + `
open f /lower/mf creat|rdwr 0644
wbytes f 8192 a
close f
open f /lower/mf2 creat|rdwr 0644
wbytes f 4096 c
close f
omount /m lowerdir=/lower,upperdir=/upper
open f /m/mf rdonly 0
mmap m1 f ms1 0x10000 0x2000 0x0 0
mmap m2 f ms2 0x40000 0x1000 0x1000 1
translate m1 0x0 0x1000 0x0 0x2000
translate m2 0x1000 0x2000 0x1000 0x2000
ostate /m/mf
open g /m/mf rdwr 0
ostate /m/mf
log
translate m1 0x0 0x1000 0x0 0x2000
translate m2 0x1000 0x2000 0x1000 0x2000
pwbytes g 0 10 b
rsum f 0 20
rsum g 8180 20
munmap m1
munmap m2
log
mem
mmap m3 g ms3 0x80000 0x1000 0x0 1
translate m3 0x0 0x1000 0x0 0x1000
munmap m3
open h /m/mf2 rdonly 0
mmap m4 h ms4 0x90000 0x1000 0x0 0
open k /m/mf2 rdwr|trunc 0
log
tstat /m/mf2
translate m4 0x0 0x1000 0x0 0x1000
munmap m4
log
close h
close k
open d /m rdonly 0
mmap m5 d ms5 0xa0000 0x1000 0x0 0
close d
open s /lower/mf rdonly 0
close s
mknod /m/fifo 010644
close f
close g
mem
umount /m
mem
`,

	// Scratch mode and permissions of unprivileged users.
	`newov 8589934592
` + overlayLayers + `
open f /lower/a creat|rdwr 0644
write f root-owned
close f
open f /lower/s creat|rdwr 06755
write f setid
close f
setx /lower/s security.capability hex:0000000200000000000000000000000000000000 0
open f /lower/b creat|rdwr 0644
close f
mkdir /lower/sgid 02775
setstat /lower/sgid gid=50
mkdir /lower/sticky 01777
open f /lower/sticky/rootfile creat|rdwr 0644
close f
mknod /lower/fifo 010666
oimount /m /upper /lower scratch
as user
open f /m/a wronly 0
tstat /upper/a
write f X
close f
open f /m/a rdwr|trunc 0
tstat /m/a
close f
setstat /m/a size=1
setstat /m/a atime=now mtime=now
setstat /m/a atime=5
setstat /m/a mode=0777
setstat /m/a uid=1000
setx /m/a user.k v 0
getx /m/a user.k 10
setx /m/a trusted.k v 0
rmx /m/a user.k
open f /m/s wronly 0
tstat /m/s
listx /upper/s 200
close f
access /m/b 2
access /m/fifo 2
mkdir /m/newdir 0755
tstat /m/newdir
open f /m/newfile creat|rdwr 0644
tstat /m/newfile
close f
open f /m/sgid/f creat|rdwr 02755
tstat /m/sgid/f
close f
mkdir /m/sgid/dd 0755
tstat /m/sgid/dd
mknod /m/sgid/fifo 012755
tstat /m/sgid/fifo
unlink /m/sticky/rootfile
link /m/b /m/b2
link /m/s /m/s2
link /m/fifo /m/fifo2
as root
tstat /m/b2
umount /m
oimount /m /upper /lower
as user
open f /m/b wronly 0
setstat /m/b size=0
setx /m/b user.k v 0
unlink /m/sticky/rootfile
mkdir /m/sticky/mine 0755
tstat /m/sticky/mine
as root
umount /m
`,

	// The unused dentry cache, inotify, and overlays without an upper layer.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower/d 0755
open f /lower/d/f1 creat|rdwr 0644
close f
open f /lower/d/f2 creat|rdwr 0644
close f
open f /lower/d/f3 creat|rdwr 0644
close f
open f /lower/d/f4 creat|rdwr 0644
close f
open f /lower/d/f5 creat|rdwr 0644
close f
open f /lower/d/f6 creat|rdwr 0644
close f
omount /m lowerdir=/lower,upperdir=/upper
olimit /m 4
ocache /m
tstat /m/d/f1
ocache /m
tstat /m/d/f2
tstat /m/d/f3
tstat /m/d/f4
tstat /m/d/f5
tstat /m/d/f6
ocache /m
tstat /m/d/f1
ocache /m
olimit /m 0
tstat /m/d/f2
tstat /m/d/f3
ocache /m
odrain /m
ocache /m
tstat /m/d/f1
ocache /m
inotify in
iwatch in /m/d fff
iwatch in /m/d/f1 fff
open f /m/d/f1 rdwr 0
write f data
close f
iread in 4096
setstat /m/d/f1 mode=0600
setx /m/d/f2 user.a b 0
open f /m/d/new creat|rdwr 0644
close f
mkdir /m/d/sub 0755
rename /m/d/f3 /m/d/f3b
unlink /m/d/f1
rmdir /m/d/sub
link /m/d/f2 /m/d/f2b
iread in 4096
inotify in2
iwatch in2 /m/d/f4 fff
iwatch in2 /m/d/f5 fff
unlink /m/d/f4
rename2 /m/d/f5 /m/d/f6 exchange
iread in2 4096
close in2
close in
ocache /m
syncall
numfiles
umount /m
omount /m lowerdir=/lower:/lower2
open f /m/d/f2 rdwr 0
open f /m/d/f2 rdonly 0
read f 10
close f
setstat /m/d/f2 mode=0600
setx /m/d/f2 user.a b 0
mkdir /m/nd 0755
unlink /m/d/f2
rmdir /m/d
rename /m/d /m/d3
link /m/d/f2 /m/zz
symlink x /m/zz
access /m/d/f2 2
osync /m
umount /m
owhiteout /upper/wo
tstat /upper/wo
owhiteout /upper/wo
`,
	// Renames of merged directories, exchanges, and replaced directories
	// that hold whiteouts.
	`newov 8589934592
` + overlayLayers + `
mkdir /lower/a 0755
mkdir /lower/a/b 0755
mkdir /lower/a/b/c 0755
open f /lower/a/b/c/deep creat|rdwr 0644
write f deep
close f
symlink ../x /lower/a/b/link
mkdir /lower/p 0755
open f /lower/p/pf creat|rdwr 0644
close f
mkdir /lower/q 0755
open f /lower/q/qf creat|rdwr 0644
close f
mkdir /lower/r 0755
open f /lower/r/gone creat|rdwr 0644
close f
mkdir /lower/s 0755
mkdir /lower/sticky 01777
open f /lower/sticky/rootfile creat|rdwr 0644
close f
mkdir /upper/u 0755
omount /m lowerdir=/lower,upperdir=/upper
rename /m/a /m/u/a2
tstat /upper/u/a2/b/c/deep
getx /upper/u/a2 trusted.overlay.opaque 10
getx /upper/u/a2/b trusted.overlay.opaque 10
readlink /m/u/a2/b/link
tstat /upper/a
open f /m/u/a2/b rdonly 0
dirents f
close f
rename2 /m/p /m/q exchange
tstat /m/p/qf
tstat /m/q/pf
getx /upper/p trusted.overlay.opaque 10
getx /upper/q trusted.overlay.opaque 10
unlink /m/r/gone
rename /m/s /m/r
open f /upper/r rdonly 0
dirents f
close f
getx /upper/r trusted.overlay.opaque 10
rmdir /m/u
rmdir /m/u/a2/b/c
unlink /m/u/a2/b/c/deep
rmdir /m/u/a2/b/c
open f /m/u/a2/b rdonly 0
dirents f
close f
mkdir /m/newdir 0755
rename /m/newdir /m/u
tstat /m/u
open f /upper rdonly 0
dirents f
close f
as user
unlink /m/sticky/rootfile
rename /m/sticky/rootfile /m/sticky/mine
mkdir /m/sticky/mine 0755
rename /m/sticky/mine /m/sticky/mine2
rmdir /m/sticky/mine2
as root
umount /m
`,
	// TarUpperLayer writes the upper tmpfs: whiteouts are character
	// devices 0/0 that share one inode, so later ones are hard links. The
	// upper layer creates each directory's children in ascending name
	// order, the order the ttar command requires.
	`newov 8589934592
mkdir /lo 0755
mkdir /up 0755
mkdir /m 0755
tmount /lo ''
tmount /up ''
mkdir /lo/d 0755
open f /lo/d/x creat|rdwr 0644
wbytes f 10 a
close f
open f /lo/d/y creat|rdwr 0644
close f
mkdir /lo/e 0755
open f /lo/y creat|rdwr 0644
close f
mkdir /lo/z 0755
oimount /m /up /lo
ttar /m
tick 1000000000
unlink /m/d/x
unlink /m/d/y
open f /m/e/n creat|rdwr 0600
wbytes f 3 b
close f
unlink /m/y
rmdir /m/z
mkdir /m/z 0700
ttar /m
umount /m
ttar /up
ttar /
`,
}
