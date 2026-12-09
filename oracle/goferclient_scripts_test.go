package main

// Scripts for the gofer client golden (goferclient_golden_test.go). Each
// script starts with "newgc <total host memory>". Lines starting with # are
// comments. The memfs server tree (newMemServerFS) holds /file (20 bytes and
// two xattrs), /dir, /dir/sub, /dir/f2, /lnk -> dir/sub, and /null, a
// character device.

var goferClientScripts = []string{
	// Mount options and their errors.
	`newgc 8589934592
mkdir /m 0755
gmount /m a trans=x
gmount /m a dcache=abc
gmount /m a dfltuid=-1
gmount /m a cache=bogus
gmount /m a char_device_policy=bogus
gmount /m a unknown=1
gmount /m a aname=rel
gmount /m a aname=/nope
gmount /m a disable_file_handle_sharing,overlayfs_stale_read
gmount /m a directfs
gmount /m a -
gmopts /m
gtree /m
gcache /m
tstat /m
umount /m
gmount /m a cache=fscache_writethrough,dcache=7,dfltuid=5,dfltgid=6,force_page_cache,limit_host_fd_translation,disable_fifo_open,virtual_inode_numbers
gmopts /m
tstat /m
tstat /m/file
tstat /m/dir
umount /m
gmount /m a cache=remote_revalidating,aname=/dir,disable_file_handle_sharing
gmopts /m
tstat /m
tstat /m/f2
gtree /m
umount /m
`,
	// Lookups, the dentry tree, and the dentry cache.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
tstat /m/file
gtree /m
gcache /m
tstat /m/dir/sub
gtree /m
gcache /m
tstat /m/dir/nope
tstat /m/nope/x
tstat /m/file/x
gtree /m
gcache /m
tstat /m/lnk
tstat /m/lnk nofollow
readlink /m/lnk
readlink /m/file
gtree /m
tstat /m/dir/../file
tstat /m/./dir/./sub/..
get /m/dir/sub search
access /m/file 4
access /m/dir/sub 1
as user
access /m/dir/sub 1
tstat /m/dir/sub/x
as root
tstatfs /m
tstatfs /m/dir
statfs /m
gcache /m
drain /m
gcache /m
gtree /m
tstat /m/dir/f2
gtree /m
umount /m
`,
	// The LRU dentry cache with a small limit.
	`newgc 8589934592
mkdir /m 0755
gmount /m a dcache=2
tstat /m/file
gcache /m
tstat /m/dir/sub
gcache /m
tstat /m/dir/f2
gcache /m
gtree /m
tstat /m/lnk
gcache /m
gtree /m
open f /m/dir/f2 rdonly 0
gcache /m
gtree /m
close f
gcache /m
gtree /m
drain /m
gcache /m
gtree /m
umount /m
`,
	// Regular file I/O through the page cache.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
open f /m/file rdwr 0
gtree /m
read f 5
pread f 3 4
rsum f 0 100
fstat f
tfstat f
tick 1000
write f XYZ
tfstat f
srv a cat file
fsync f
srv a cat file
pwbytes f 4096 10 q
tfstat f
rsum f 0 5000
srv a cat file
pwrite f 30 tail
rsum f 0 5000
seek f 0 2
seek f 0 3
seek f 9000 3
seek f 0 4
seek f -1 0
seek f 0 7
rwflags f 10
pread f 9000 4
tick 1000
fallocate f 0 0 6000
tfstat f
fallocate f 0 0 100
tfstat f
srv a cat file
gsync /m
srv a cat file
fclose f
gtree /m
open g /m/file rdonly 0
rsum g 0 7000
fstatx g 7ff
close g
open h /m/file wronly|trunc 0
tfstat h
srv a cat file
pwbytes h 0 5 z
close h
srv a cat file
setstat /m/file size=3
tstat /m/file
srv a cat file
open a /m/file wronly|append 0
write a APP
pwrite a 0 B
close a
srv a cat file
open o /m/file rdwr|direct 0
pwrite o 1 dd
pread o 0 8
close o
srv a cat file
open s /m/file rdwr|sync 0
pwrite s 0 SS
close s
srv a cat file
open x /m/file rdonly|exec 0
close x
open w /m/dir wronly 0
open d /m/dir rdonly|creat 0
open p /m/dir rdonly|direct 0
open l /m/lnk rdonly|nofollow 0
gtree /m
umount /m
srv a cat file
`,
	// Writethrough and remote_revalidating caching.
	`newgc 8589934592
mkdir /w 0755
gmount /w a cache=fscache_writethrough
open f /w/file rdwr 0
rsum f 0 100
pwrite f 0 WT
srv a cat file
pwbytes f 4096 3 k
srv a cat file
close f
umount /w
mkdir /s 0755
gmount /s b cache=remote_revalidating
tstat /s/file
gtree /s
srv b write file NEWDATA
tstat /s/file
srv b rm file
tstat /s/file
gtree /s
srv b add file 0100600 abc
tstat /s/file
gtree /s
tstat /s/dir/sub
srv b rm dir/sub
tstat /s/dir/sub
tstat /s/dir/../dir/f2
gtree /s
open f /s/dir/f2 rdwr 0
rsum f 0 100
srv b write dir/f2 changed!!
rsum f 0 100
tfstat f
fstatx f 7ff
pwrite f 0 C
srv b cat dir/f2
setstat /s/dir/f2 mode=0640
srv b cat dir/f2
tstat /s/dir/f2
close f
mkdir /s/nd 0700
srv b ls .
rename /s/nd /s/nd2
srv b ls .
rename2 /s/nd2 /s/nd3 noreplace
mmap m1 f ms 0x10000 0x1000 0 0
umount /s
`,
	// Directories, links, and renames.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
open d /m/dir rdonly|directory 0
dirents d
mkdir /m/dir/newd 0750
tstat /m/dir/newd
dirents d
seek d 0 0
dirents d
seek d 1 1
dirents d
seek d -5 1
seek d 0 2
close d
open r /m rdonly 0
dirents r
close r
mkdir /m/dir/newd 0750
mkdir /m/dir/./x 0750
symlink target /m/dir/sl
readlink /m/dir/sl
tstat /m/dir/sl nofollow
link /m/file /m/dir/hl
tstat /m/dir/hl
tstat /m/file
gtree /m
link /m/dir /m/dir/hd
unlink /m/dir/hl
tstat /m/file
rename /m/dir/f2 /m/dir/f3
tstat /m/dir/f2
tstat /m/dir/f3
rename /m/dir/f3 /m/file
tstat /m/file
rename2 /m/dir/sl /m/dir/newd exchange
tstat /m/dir/sl
tstat /m/dir/newd nofollow
rename2 /m/dir/sl /m/dir/newd exchange
rename2 /m/dir/sl /m/lnk noreplace
rename2 /m/dir/sl /m/lnk2 noreplace|exchange
rename /m/dir /m/dir/sub/x
rename /m/dir/sub /m/sub2
tstat /m/sub2
rmdir /m/dir/newd
rmdir /m/dir
rmdir /m/dir/.
rmdir /m/dir/..
unlink /m/dir
unlink /m/dir/.
unlink /m/file/
unlink /m/nope
rmdir /m/nope
srv a ls .
srv a ls dir
gtree /m
gcache /m
umount /m
`,
	// Special files, synthetic files, and sockets.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
mknod /m/fifo 010644
tstat /m/fifo
open p /m/fifo rdonly|nonblock 0
mknod /m/sock 0140755
tstat /m/sock
open q /m/sock rdonly 0
gbep /m/sock
gbep /m/file
gbep /m/nope
bindsock /m/bs ep1
tstat /m/bs
gbep /m/bs
open n /m/null rdwr 0
mknoddev /m/dev2 020644 1 3
tstat /m/dev2
open n /m/dev2 rdwr 0
synthmp /m/panic
tstat /m/panic
synthmp /m/panic/sub
tstat /m/panic/sub
mkdir /m/panic/d 0755
mknod /m/panic/f 010644
open o /m/panic rdonly|directory 0
dirents o
close o
tstatfs /m/panic/sub
xattr /m/panic
gtree /m
srv a ls .
rmdir /m/panic/sub
rmdir /m/panic
gtree /m
umount /m
gmount /m a char_device_policy=passthrough
open n /m/null rdwr 0
umount /m
gmount /m a disable_fifo_open
open p /m/fifo rdonly|nonblock 0
umount /m
`,
	// Extended attributes.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
listx /m/file 100
getx /m/file user.a 100
getx /m/file user.b 3
getx /m/file user.nope 100
getx /m/file user.nope 100
getx /m/file trusted.x 100
getx /m/file system.x 100
setx /m/file user.c hello 0
listx /m/file 100
getx /m/file user.c 100
setx /m/file user.c again 1
setx /m/file user.d x 2
setx /m/file security.x x 0
rmx /m/file user.a
rmx /m/file user.a
listx /m/file 100
getx /m/file user.a 100
fxattr x user.e val
open x /m/file rdonly 0
fxattr x user.e val
close x
listx /m/file 3
as user
getx /m/dir/sub user.a 100
setx /m/file user.u v 0
as root
umount /m
gmount /m b cache=remote_revalidating
listx /m/file 100
getx /m/file user.a 100
setx /m/file user.z zz 0
getx /m/file user.z 100
umount /m
`,
	// Owners, modes, and times.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
tstat /m/file
chmod /m/file 04755
tstat /m/file
chown /m/file 7 8
tstat /m/file
srv a cat file
tick 5000
setstat /m/file atime=10 mtime=20
tstat /m/file
setstat /m/file mtime=now
tstat /m/file
setstat /m/file ctime=5
setstat /m/dir size=3
setstat /m/lnk size=3 nofollow
open f /m/file rdwr 0
fsetstat f mode=06777
tfstat f
write f w
tfstat f
srv a cat file
close f
open n /m/new creat|rdwr|excl 0640
tfstat n
open n2 /m/new creat|excl|rdwr 0640
open n3 /m/new creat|rdwr 0640
write n hi
close n
close n3
srv a cat new
gtree /m
as user
open u /m/file rdonly 0
open u /m/dir/sub/x creat|rdwr 0644
mkdir /m/dir/sub/y 0755
as root
umount /m
`,
	// Memory mappings through the page cache.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
open f /m/file rdwr 0
pwbytes f 0 8192 m
mmap m1 f ms1 0x10000 0x2000 0 1
translate m1 0 0x1000 0 0x2000
translate m1 0x1000 0x3000 0x1000 0x3000
translate m1 0x3000 0x4000 0x3000 0x4000
log
pwbytes f 0 10 n
setstat /m/file size=100
log
translate m1 0 0x1000 0 0x2000
munmap m1
mmap m2 f ms2 0x20000 0x1000 0 0
translate m2 0 0x1000 0 0x1000
munmap m2
close f
umount /m
gmount /m a cache=remote_revalidating
open f /m/file rdonly 0
mmap m3 f ms3 0x10000 0x1000 0 0
close f
umount /m
gmount /m a cache=fscache_writethrough
open f /m/file rdwr 0
mmap m4 f ms4 0x10000 0x1000 0 1
close f
umount /m
gmount /m a disable_file_handle_sharing
open f /m/file rdwr 0
mmap m5 f ms5 0x10000 0x1000 0 0
pwrite f 0 abc
pread f 0 5
tfstat f
fsync f
fready f
close f
umount /m
`,
	// Sockets bound through the gofer by a host-bound endpoint.
	`newgc 8589934592
mkdir /m 0755
gmount /m a -
hbind /m/hb ep1
tstat /m/hb
gtree /m
gbep /m/hb
hep ep1 notify
hep ep1 accept
hep ep1 listen -1
hep ep1 listen 4
hep ep1 accept
hbind /m/hb ep2
hbind /m/hb2 ep3 fail
tstat /m/hb2
srv a ls .
hep ep3 notify
unlink /m/hb
gtree /m
gcache /m
hep ep1 close
hep ep1 notify
umount /m
`,
	// Host FD donation over the real gofer server (runsc/gofer/fs).
	`newgc 8589934592
mkdir /h 0755
hmount /h t -
gmopts /h
tstat /h/hfile
open f /h/hfile rdonly 0
gtree /h
rsum f 0 9000
open g /h/hfile rdwr 0
gtree /h
pwrite g 4 XY
rsum f 0 10
hcat t hfile
hwrite t hfile 0 Z
rsum g 0 4
pwbytes g 8190 4 e
tfstat f
hcat t hfile
mmap m1 f ms1 0x10000 0x2000 0 0
translate m1 0 0x1000 0 0x2000
mmap m2 g ms2 0x20000 0x1000 0 1
translate m2 0 0x1000 0 0x1000
munmap m1
munmap m2
fallocate g 0 0 9000
tfstat g
fsync g
seek g 0 2
close f
close g
open w /h/hfile wronly 0
pwrite w 0 W
close w
hcat t hfile
open d /h/hdir rdonly|directory 0
fstatx d 7ff
close d
tstat /h/hdir/inner
tstat /h/hlnk
readlink /h/hlnk nofollow
tstat /h/hfifo
open p /h/hfifo wronly|nonblock 0
open r /h/hfifo rdonly|nonblock 0
fready r
read r 10
hfifow t hfifo pipedata
fready r
read r 4
read r 10
close p
open p /h/hfifo wronly|nonblock 0
write p xyz
read r 10
close p
close r
tstat /h/hsock
gbep /h/hsock
mkdir /h/new 0700
open n /h/new/f creat|rdwr 0640
write n created
tfstat n
close n
hcat t new/f
rename /h/new/f /h/new/g
hcat t new/g
symlink hfile /h/sl
readlink /h/sl
link /h/hfile /h/hl
tstat /h/hl
unlink /h/hl
setstat /h/new/g size=3 mode=0600
hcat t new/g
tstat /h/new/g
setx /h/new/g user.k v 0
getx /h/new/g user.k 10
listx /h/new/g 100
rmx /h/new/g user.k
listx /h/new/g 100
gtree /h
umount /h
hmount /h t force_page_cache
open f /h/hfile rdwr 0
rsum f 0 9000
pwrite f 0 P
hcat t hfile
fsync f
hcat t hfile
mmap m3 f ms3 0x10000 0x1000 0 1
translate m3 0 0x1000 0 0x1000
munmap m3
close f
umount /h
hmount /h t cache=remote_revalidating
open f /h/hfile rdonly 0
rsum f 0 4
hwrite t hfile 0 Q
rsum f 0 4
mmap m4 f ms4 0x10000 0x1000 0 0
translate m4 0 0x1000 0 0x1000
munmap m4
close f
umount /h
hmount /h t disable_file_handle_sharing
open f /h/hfile rdwr 0
pwrite f 0 S
pread f 0 3
mmap m5 f ms5 0x10000 0x1000 0 0
translate m5 0 0x1000 0 0x1000
munmap m5
close f
hcat t hfile
umount /h
`,
	// Directfs over a host tree: the real gofer server donates a host FD to
	// the mount point and the client makes host syscalls (directfs_inode.go).
	// Sockets fall back to lisafs (gtree flag L) for connect, bind, and
	// xattrs.
	`newgc 8589934592
mkdir /h 0755
dmount /h t -
gmopts /h
gtree /h
tstat /h
tstat /h/hfile
open f /h/hfile rdonly 0
gtree /h
rsum f 0 9000
open g /h/hfile rdwr 0
gtree /h
pwrite g 4 XY
rsum f 0 10
hcat t hfile
hwrite t hfile 0 Z
rsum g 0 4
pwbytes g 8190 4 e
tfstat f
hcat t hfile
mmap m1 f ms1 0x10000 0x2000 0 0
translate m1 0 0x1000 0 0x2000
mmap m2 g ms2 0x20000 0x1000 0 1
translate m2 0 0x1000 0 0x1000
munmap m1
munmap m2
fallocate g 0 0 9000
tfstat g
fsync g
seek g 0 2
close f
close g
hcat t hfile
tstat /h/hdir
tstat /h/hdir/inner
tstat /h/hdir/nope
tstat /h/hfile/x
open d /h/hdir rdonly|directory 0
fstatx d 7ff
sdirents d
close d
tstat /h/hlnk
tstat /h/hlnk nofollow
readlink /h/hlnk
readlink /h/hfile
tstat /h/hfifo
open p /h/hfifo wronly|nonblock 0
open r /h/hfifo rdonly|nonblock 0
fready r
hfifow t hfifo pipedata
read r 4
close p
open p /h/hfifo wronly|nonblock 0
write p xyz
read r 20
close p
close r
tstat /h/hsock
gtree /h
gbep /h/hsock
getx /h/hsock user.k 10
listx /h/hsock 100
gtree /h
mkdir /h/new 0700
tstat /h/new
open n /h/new/f creat|rdwr 0640
write n created
tfstat n
close n
open n /h/new/f creat|excl|rdwr 0640
hcat t new/f
rename /h/new/f /h/new/g
hcat t new/g
tstat /h/new/f
rename /h/hfile /h/new/g noreplace
symlink hfile /h/sl
readlink /h/sl
tstat /h/sl nofollow
link /h/hfile /h/hl
tstat /h/hl
tstat /h/hfile
link /h/sl /h/sl2
readlink /h/sl2
tstat /h/sl2 nofollow
unlink /h/hl
tstat /h/hfile
setstat /h/new/g size=3 mode=0600
hcat t new/g
tstat /h/new/g
setstat /h/new/g atime=5 mtime=7
setstat /h/sl mode=0600 nofollow
setstat /h/sl atime=5 nofollow
setstat /h/hdir atime=5 mtime=6
setstat /h/hsock mode=0700
tstat /h/hsock
setstat /h/new/g uid=7 gid=8
tstat /h/new/g
setx /h/new/g user.k v 0
getx /h/new/g user.k 10
getx /h/new/g user.k 0
getx /h/new/g user.nope 10
listx /h/new/g 100
listx /h/new/g 0
rmx /h/new/g user.k
rmx /h/new/g user.k
listx /h/new/g 100
mknod /h/node 0100644
tstat /h/node
mknod /h/cdev 020644
mknod /h/blk 060644
hbind /h/bsock ep1
tstat /h/bsock
gtree /h
hep ep1 listen 4
gbep /h/bsock
hbind /h/bsock2 ep2 fail
tstat /h/bsock2
hep ep1 close
unlink /h/bsock
unlink /h/node
open d /h rdonly|directory 0
sdirents d
close d
unlink /h/new
rmdir /h/new
unlink /h/new/g
rmdir /h/new
unlink /h/sl
unlink /h/sl2
gtree /h
umount /h
dmount /h t cache=remote_revalidating
tstat /h/hdir/inner
open f /h/hfile rdonly 0
rsum f 0 4
hwrite t hfile 0 Q
rsum f 0 4
close f
hadd t hdir/inner2 abc
hrm t hdir/inner
tstat /h/hdir/inner
tstat /h/hdir/inner2
gtree /h
umount /h
dmount /h t aname=/hdir
dmount /h t disable_file_handle_sharing
open f /h/hfile rdwr 0
pwrite f 0 S
pread f 0 3
gtree /h
close f
hcat t hfile
umount /h
`,
	// Host-FD translations of a directfs file run past its end; safecopy
	// stops a copy-on-write copy at the first page that raises SIGBUS.
	`newgc 8589934592
mkdir /h 0755
dmount /h t -
open f /h/hfile rdwr 0
pwbytes f 8192 5 e
mmap m1 f ms1 0x10000 0x4000 0 0
translate m1 0 0x1000 0 0x4000
translate m1 0x2000 0x3000 0x2000 0x4000
translate m1 0x2000 0x4000 0x0 0x4000
translate m1 0x3000 0x4000 0x0 0x4000
pwbytes f 12288 1 x
translate m1 0 0x1000 0 0x4000
munmap m1
close f
umount /h
`,
}
