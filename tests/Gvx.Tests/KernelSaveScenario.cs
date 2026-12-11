// The scenarios of oracle/kernelgolden/kernel_save_test.go: the kernel
// fixture of tasks.txt in a fake-clock bubble, with the fixed feature set of
// the procfs goldens and a random source of zeros.

namespace Gvx.Tests;

/// <summary>Builds and saves the kernels of the kernelsave goldens.</summary>
internal static class KernelSaveScenario
{
    public static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    /// <summary>
    /// Skips the scenarios whose host files root made and owns in the
    /// goldens (goferdirect and hostfs): another user gets other owners and
    /// fails to give new files to the sandbox's root, as Go does.
    /// </summary>
    public static void SkipUnlessRecordingUser(string name) =>
        Assert.SkipWhen(name is "goferdirect" or "hostfs" && Gvx.Interop.Posix.Geteuid() != 0,
            $"the {name} scenario was recorded as root: its host files belong to root");

    /// <summary>The operations of each scenario (Go kernelSaveScenarios).</summary>
    public static string[] Script(string name) => name switch
    {
        "init" => [],
        "procs" => ["fork 1", "fork 2", "clone 1 0x50f00 1", "setsid 2", "setpgid 1 3 0", "sigaction 1 10 h 0x0 0x200", "sigmask 1 0x200"],
        "signals" =>
        [
            "sigaction 1 10 h 0x0 0x0", "sigaction 1 12 h 0x0 0x0", "sigaction 1 14 h 0x0 0x0", "sigaction 1 34 h 0x0 0x0",
            "sigmask 1 0x200000a00", "kill 1 1 10", "tkill 1 1 34", "tkill 1 1 34", "setitimer 1 0 50000 0",
            "tcreate 1 1 0 12 0 7", "tset 1 0 0 30000000 0", "fork 1", "kill 1 2 19",
        ],
        "seccomp" => ["sigaction 1 31 h 0x0 0x0", "fork 1", "seccomp 2 0 1", "seccomp 2 0 11", "clone 2 0x50f00 1"],
        "pipes" => ["pipe 1", "dup 1 1 10", "cloexec 1 10 1", "fork 1", "close 2 0", "pipe 2"],
        "sockets" =>
        [
            "sock pair 1 1 0", "sock send 0 0 616263", "sock send 0 0 646566", "sock recv 1 0 2", "sock send 1 0 7879",
            "sock pair 1 5 0", "sock send 2 0 01020304", "sock send 2 0 05", "sock setopt 3 1 16 01000000", "sock shutdown 2 1",
            "sock pair 1 2 0", "sock send 4 0 aabb", "sock setopt 5 1 7 00400000", "sock socket 1 2 0", "fork 1",
        ],
        "cputimers" =>
        [
            "setitimer 1 1 50000 0", "setitimer 1 2 70000 10000", "tcreate 1 2 0 12 0 7", "tset 1 0 0 30000000 0",
            "tcreate 1 3 0 14 0 8", "tset 1 1 0 20000000 5000000", "tcreate 1 3 0 14 0 9", "tset 1 2 0 20000000 0",
        ],
        "pidfd" => ["fork 1", "clone 2 0x50f00 1", "pidfd 1 2 0", "pidfd 1 2 0", "pidfd 1 3 0x80"],
        "rights" =>
        [
            "sock pair 1 1 0", "pipe 1", "sock fwrite 3 6869", "sock rights 0 0 2 3", "close 1 3", "sock pair 1 2 0",
            "sock rights 3 0 0", "sock rights 3 0 2 2", "close 1 2", "sock pair 1 1 0", "sock rights 2 0 4", "sock recv 5 2 1",
        ],
        "bound" =>
        [
            "sock socket 1 1 0", "sock bind 0 un:/s1", "sock listen 0 4", "sock socket 1 1 0", "sock connect 1 un:/s1",
            "sock socket 1 2 0", "sock bind 2 un:@abs", "sock socket 1 2 0", "sock send 3 0 6162 un:@abs", "sock socket 1 5 0",
            "sock bind 4 un:@seq", "sock listen 4 1", "sock socket 1 2 0", "sock bind 5 un:/d1", "sock send 3 0 63 un:/d1",
            "sock socket 1 2 0", "sock bind 6 un:",
        ],
        "soerror" => ["sock socket 1 1 0", "sock bind 0 un:/s2", "sock listen 0 1", "sock socket 1 1 0", "sock connect 1 un:/s2", "sock close 0"],
        "keys" => ["key join 1 -", "fork 1", "key join 2 work", "key lookup 2 -3"],
        "landlock" => ["landlock ruleset 0x1", "landlock ruleset 0x3"],
        "pty" => ["pty open", "sock fwrite 0 68690a", "sock fwrite 1 6f7574", "pty open", "sock fwrite 2 78", "close 1 3", "fork 1"],
        "devtmpfs" =>
        [
            "fs mount devtmpfs", "fs mknod 0 null2 0o20666 1 3", "fs mknod 0 sda9 0o60640 8 9", "fs symlink 0 link2 null2",
            "fs open 0 / 0x10000", "fs open 0 pts 0x10000", "fs getdents 1",
        ],
        "sysfs" =>
        [
            "fs mount sysfs", "fs open 0 / 0x10000", "fs open 0 devices/system/cpu 0x10000", "fs open 0 devices/system/cpu/online 0",
            "fs open 0 kernel 0x10000", "fs getdents 3", "sock fread 2 2", "fs open 0 fs/cgroup 0x10000",
        ],
        "procfs" =>
        [
            "fork 1", "fs mount proc", "fs open 0 / 0x10000", "fs open 0 2 0x10000", "fs open 0 sys/kernel 0x10000",
            "fs open 0 sys/kernel/hostname 0", "sock fread 3 2", "fs open 0 self/stat 0", "fs readlink 0 self",
        ],
        "host" => ["host setup", "host pipe 5 6869", "host file 6 616263", "sock fread 6 1", "fork 1"],
        "netlo" => [],
        "netudp" =>
        [
            "sock socket 2 2 0", "sock bind 0 in:127.0.0.1:2000", "sock socket 2 2 0", "sock connect 1 in:127.0.0.1:2000",
            "sock socket 2 3 17", "sock socket 17 2 768", "sock send 1 0 616263", "sock send 1 0 6465", "sock socket 2 2 0",
            "sock setopt 4 1 7 00400000", "sock socket 10 2 0", "sock bind 5 in6:00000000000000000000000000000001:2001:0",
            "sock send 5 0 7a in6:00000000000000000000000000000001:2001:0",
        ],
        "ext4lite" =>
        [
            "ext4 mount", "fs open 0 / 0x10000", "fs open 0 a.txt 0x42", "sock fwrite 1 68656c6c6f20776f726c64", "fs symlink 0 link a.txt",
            "fs mknod 0 dev 0o20644 1 3", "fs open 0 b.txt 0x42", "sock fwrite 2 0102030405", "fs open 0 a.txt 0", "sock fread 3 5",
            "fs getdents 0", "fs open 0 / 0x10000",
        ],
        "nettcp" =>
        [
            "sock socket 2 1 0", "sock bind 0 in:127.0.0.1:3000", "sock listen 0 4", "sock socket 2 1 0",
            "sock connect 1 in:127.0.0.1:3000", "settle", "sock accept 0 0", "sock send 1 0 68656c6c6f", "settle",
            "sock send 2 0 776f726c64", "settle", "sock socket 2 1 0", "sock connect 3 in:127.0.0.1:3000", "settle",
            "sock accept 0 0", "sock shutdown 3 1", "settle", "sock send 4 0 6869", "settle", "sock socket 2 1 0",
            "sock connect 5 in:127.0.0.1:3000", "settle", "sock accept 0 0", "sock close 5", "settle", "sock close 6", "settle",
            "sock socket 2 1 0", "sock connect 5 in:127.0.0.1:3000", "settle", "sock send 5 0 64", "settle", "sock socket 2 1 0",
            "sock bind 6 in:127.0.0.1:3001", "sock socket 2 1 0", "sock setopt 7 6 1 01000000",
        ],
        "cgroupfs" =>
        [
            "fork 1", "fs mount cgroup cpu,cpuacct,cpuset,devices,job,memory,pids", "fs mkdir 0 c1 0o755", "fs open 0 / 0x10000",
            "fs open 0 c1 0x10000", "fs open 0 c1/cgroup.procs 0x1", "sock fwrite 2 32", "fs open 0 c1/cpu.shares 0x2",
            "sock fwrite 3 353132", "fs open 0 c1/devices.deny 0x1", "sock fwrite 4 6320313a33207277", "fs open 0 c1/tasks 0",
            "sock fread 5 1", "fs open 0 c1/pids.max 0x1", "sock fwrite 6 3130", "fs open 0 job.id 0x1", "sock fwrite 7 37",
            "fs getdents 1",
        ],
        "vfs" =>
        [
            "fs mount devtmpfs", "fs open 0 / 0x10000", "fs open 0 f1 0x42", "pipe 1", "pipe 1", "vfs epoll", "vfs ctl 6 1 2 0x1 7",
            "vfs ctl 6 1 4 0x4 8", "vfs ctl 6 3 4 0x1 9", "sock fwrite 3 6869", "vfs wait 6 4", "vfs inotify", "vfs watch 7 0 . 0xfff",
            "vfs watch 7 0 f1 0x2", "fs mknod 0 n1 0o20666 1 3", "sock fwrite 1 61", "vfs flock 1 1 1", "vfs lock 1 1 1 0 10",
            "vfs lock 1 1 0 20 30", "fork 1",
        ],
        "procfds" =>
        [
            "fork 1", "pipe 1", "fs mount proc", "fs open 0 1/fd 0x10000", "fs readlink 2 0", "fs open 0 1/fdinfo/1 0", "sock fread 3 4",
            "fs open 0 1/task/1/children 0", "fs mount devtmpfs", "fs mknod 1 fifo 0o10644 0 0", "fs open 1 fifo 0x802", "sock fwrite 5 6869",
            "fs readlink 2 5", "fs openat 2 0 0x220000",
        ],
        "gofer" =>
        [
            "gofer mount", "fs open 0 file 0x2", "sock fwrite 0 414243", "fs open 0 dir 0x10000", "fs getdents 1", "fs open 0 dir/f2 0",
            "sock fread 2 4", "fs open 0 new.txt 0x42", "sock fwrite 3 6869", "fs symlink 0 sl file", "fs mkdir 0 newdir 0o755",
            "fs open 0 gone 0x42", "sock fwrite 4 64656164", "fs open 0 gone 0", "fs unlink 0 gone",
        ],
        // A remote revalidating gofer mount whose files the server changes
        // before a save that validates metadata (kernel_savevalidate_test.go).
        "gofervalidate" =>
        [
            "gofer rmount", "fs open 0 dir 0x10000", "fs open 0 file 0", "fs open 0 dir/f2 0", "fs stat 0 f2", "fs stat 0 ../file",
            "gofer touch 0 file 7a7a7a", "gofer touch 0 dir/f2 6e6577206c6f6e67657220646174612121", "gofer savevalidate",
        ],
        "goferdirect" =>
        [
            "gofer dmount", "fs open 0 hfile 0x2", "sock fwrite 0 414243", "fs open 0 hdir 0x10000", "fs open 0 hdir/inner 0", "sock fread 2 1",
            "fs open 0 new.txt 0x42", "sock fwrite 3 6869", "fs symlink 0 sl hfile", "fs mkdir 0 newdir 0o755", "fs open 0 gone 0x42",
            "sock fwrite 4 64656164", "fs open 0 gone 0", "fs unlink 0 gone",
        ],
        "whiteout" => ["fs mount devtmpfs", "fs mknod 0 wh1 0o20000 0 0", "fs mknod 0 wh2 0o20000 0 0", "fs open 0 / 0x10000"],
        "eventfd" =>
        [
            "sigaction 1 64 h 0x0 0x0", "vfs eventfd 3 0", "vfs eventfd 2 1", "sock pair 1 1 0", "vfs epoll", "vfs ctl 4 1 0 0x1 7",
            "vfs ctl 4 1 2 0x1 8", "vfs ctl 4 1 3 0x4 9", "sock fwrite 0 0500000000000000",
        ],
        "overlaymf" =>
        [
            "fs mount tmpfs", "fs open 0 low 0x42", "sock fwrite 0 6c6f776572", "close 1 0", "fs pmount /", "fs overlay 1 0",
            "fs open 2 low 0x2", "sock fwrite 0 4c", "fs open 2 new.txt 0x42", "sock fwrite 1 6e6577", "fs open 2 / 0x10000",
        ],
        "overlay" =>
        [
            "fs mount tmpfs", "fs mkdir 0 dir 0o755", "fs open 0 dir/low 0x42", "sock fwrite 0 6c6f776572", "fs open 0 ro 0x42",
            "sock fwrite 1 726561646f6e6c79", "fs open 0 gone 0x42", "fs symlink 0 lnk dir/low", "close 1 0", "close 1 1",
            "close 1 2", "fs mount tmpfs", "fs overlay 1 0", "fs open 2 / 0x10000", "fs getdents 0", "fs open 2 ro 0",
            "sock fread 1 2", "fs open 2 dir/low 0x2", "sock fwrite 2 4c", "fs open 2 new.txt 0x42", "sock fwrite 3 6e6577",
            "fs mkdir 2 newdir 0o755", "fs unlink 2 gone", "fs open 2 dir 0x10000", "fs getdents 4",
        ],
        "hosttty" =>
        [
            "host setup", "host console", "host expose", "host ctty 1",
            "host tcsets 0 0005000005000000bf0000003b8b000000031c7f150400010011131a00120f1716000000", "sock fwrite 1 6f6b",
            "host ttyout 2", "fork 1",
        ],
        "procnet" =>
        [
            "fork 1", "fs mount proc", "fs open 0 1/net 0x10000", "fs open 0 net/dev 0", "sock fread 1 80", "fs open 0 1/net/tcp6 0",
            "fs open 0 2/net/unix 0", "fs open 0 1/net/if_inet6 0", "fs open 0 1/net/snmp 0", "sock fread 5 40", "fs open 0 1/net/route 0",
            "fs open 0 1/net/netstat 0", "fs open 0 1/net/udp 0", "fs open 0 1/net/tcp 0", "fs open 0 1/net/psched 0",
        ],
        "neterrq" =>
        [
            "sock socket 2 2 0", "sock setopt 0 0 11 01000000", "sock connect 0 in:127.0.0.1:2999", "sock send 0 0 616263", "settle",
            "sock send 0 0 64", "settle", "sock socket 10 2 0", "sock setopt 1 41 25 01000000",
            "sock connect 1 in6:00000000000000000000000000000001:2998:0", "sock send 1 0 78", "settle", "sock socket 2 2 0",
            "sock connect 2 in:127.0.0.1:2997", "sock send 2 0 79", "settle",
        ],
        "hostinet" =>
        [
            "sock socket 2 1 0", "sock setopt 0 1 15 01000000", "sock bind 0 in:127.0.0.1:47613", "sock listen 0 8", "sock socket 2 2 0",
            "sock socket 2 1 0", "vfs epoll", "vfs ctl 3 1 0 0x1 7", "vfs ctl 3 1 2 0x5 8",
        ],
        "signalfd" =>
        [
            "sigmask 1 0x200", "vfs signalfd 0x200", "vfs signalfd 0x4000", "vfs epoll", "vfs ctl 2 1 0 0x1 7", "kill 1 1 10", "fork 1",
        ],
        "procsys" =>
        [
            "fs mount proc", "fs open 0 sys/vm 0x10000", "fs open 0 sys/fs 0x10000", "fs open 0 sys/user 0x10000",
            "fs open 0 sys/kernel/random 0x10000", "fs open 0 sys/net/ipv4 0x10000", "fs open 0 sys/net/ipv6/conf/all 0x10000",
            "fs open 0 sys/vm/mmap_min_addr 0", "sock fread 6 2", "fs open 0 sys/fs/nr_open 0x2", "sock fwrite 7 32303438",
            "fs open 0 sys/net/ipv4/ip_forward 0x2", "sock fwrite 8 31", "fs open 0 sys/net/ipv6/conf/default/forwarding 0x2",
            "sock fwrite 9 31",
        ],
        "memdev" =>
        [
            "fs mount devtmpfs", "fs memdev", "fs mknod 0 n 0o20666 1 3", "fs mknod 0 z 0o20666 1 5", "fs mknod 0 f 0o20666 1 7",
            "fs mknod 0 u 0o20666 1 9", "fs open 0 n 0x2", "fs open 0 z 0", "fs open 0 f 0x2", "fs open 0 u 0", "sock fread 3 4", "fork 1",
        ],
        "sysvshm" =>
        [
            "ipc shmget 1234 8192 0x3b6", "ipc shmat", "ipc poke 0 68656c6c6f", "ipc shmget 0 4096 0x1b6", "ipc shmat", "fork 1",
        ],
        "cgroup2" =>
        [
            "fs mount cgroup2", "fs mkdir 0 c1 0o755", "fs open 0 c1 0x10000", "fs open 0 c1/cgroup.events 0", "sock fread 1 5",
            "fs open 0 c1/cgroup.type 0", "fs open 0 c1/cgroup.freeze 0", "fs open 0 c1/cgroup.max.depth 0",
        ],
        "cgroup2ctl" =>
        [
            "fs mount cgroup2", "fs open 0 . 0x10000", "fs open 0 cgroup.subtree_control 0x1",
            "sock fwrite 1 2b637075202b637075736574202b696f202b6d656d6f7279202b70696473", "fs mkdir 0 c1 0o755",
            "fs open 0 c1/memory.max 0x1", "sock fwrite 2 31303733373431383234", "fs open 0 c1/memory.high 0x1",
            "sock fwrite 3 353336383730393132", "fs open 0 c1/memory.oom.group 0x1", "sock fwrite 4 31",
            "fs open 0 c1/memory.min 0x1", "sock fwrite 5 34303936", "fs open 0 c1/memory.low 0x1", "sock fwrite 6 38313932",
            "fs open 0 c1/memory.swap.max 0x1", "sock fwrite 7 30", "fs open 0 c1/memory.swap.high 0x1",
            "sock fwrite 8 3635353336", "fs open 0 c1/pids.max 0x1", "sock fwrite 9 3530", "fs open 0 c1/cpu.max 0x1",
            "sock fwrite 10 353030303020313030303030", "fs open 0 c1/cpu.weight 0x1", "sock fwrite 11 323030",
            "fs open 0 c1/cpu.max.burst 0x1", "sock fwrite 12 31303030", "fs open 0 c1/cpu.idle 0x1", "sock fwrite 13 31",
            "fs open 0 c1/cpuset.cpus 0x1", "sock fwrite 14 30", "fs open 0 c1/cpuset.mems 0x1", "sock fwrite 15 30",
            "fs open 0 c1/io.weight 0x1", "sock fwrite 16 64656661756c7420333030", "fs open 0 c1/io.max 0x1",
            "sock fwrite 17 383a3020726270733d313034383537362077696f70733d313030", "fs open 0 c1/pids.events 0",
            "fs open 0 c1/memory.events.local 0", "sock fread 18 5",
        ],
        "cgroup2klog" =>
        [
            "fs mount cgroup2", "klog emit 6 68656c6c6f206b65726e656c", "klog emit 3 6c696e652074776f0a6c696e65207468726565",
            "klog mem 0x40000000",
        ],
        "sysvsem" =>
        [
            "ipc semget 4321 3 0x3b6", "ipc semset 1 0 5", "ipc semop 1 1 2", "ipc semget 0 2 0x1b6", "ipc msgget 777 0x3b6",
            "ipc msgsnd 1 1 68656c6c6f", "ipc msgsnd 1 2 776f726c64", "ipc msgget 0 0x1b6", "ipc msgsnd 2 5 78",
            "ipc msgrcv 2 0 16", "ipc msgsnd 2 6 7a7a",
        ],
        "procconf" =>
        [
            "fs mount proc", "fs open 0 sys/net/ipv4/conf 0x10000", "fs open 0 sys/net/ipv4/conf/lo/route_localnet 0x2",
            "fs open 0 sys/net/ipv4/conf/lo/rp_filter 0x2",
            "fs open 0 sys/net/ipv4/conf/lo/forwarding 0x2",
            "fs open 0 sys/net/ipv4/conf/lo/accept_local 0x2", "fs open 0 sys/net/ipv4/neigh 0x10000",
            "fs open 0 sys/net/ipv6/conf/lo 0x10000", "fs open 0 sys/net/bridge 0x10000",
            "fs renumber 0 sys/net/bridge bridge-nf-call-arptables,bridge-nf-filter-pppoe-tagged,bridge-nf-filter-vlan-tagged,bridge-nf-pass-vlan-input-dev",
            "fs open 0 sys/net/bridge/bridge-nf-call-arptables 0x2", "sock fwrite 8 30", "fs open 0 sys/net/ipv4/conf/default/rp_filter 0",
        ],
        "sysdev" =>
        [
            "fs disk 2048 1", "fs mount sysfs", "fs open 0 class/net/lo 0x10000", "fs open 0 class/net/lo/mtu 0",
            "sock fread 1 2", "fs open 0 block/vda 0x10000", "fs open 0 block/vda/size 0", "fs open 0 block/vda/ro 0",
            "fs mount bpf", "fs mkdir 1 maps 0o700", "fs open 1 maps 0x10000",
        ],
        "acl" =>
        [
            "fs mount tmpfs", "fs open 0 . 0x10000", "fs mkdirat 0 d 0o755", "fs mknodat 0 d/f 0o100644 0 0",
            "fs setxattr 0 d/f system.posix_acl_access 0200000001000600ffffffff02000400e803000002000200e903000004000400ffffffff10000600ffffffff20000400ffffffff",
            "fs setxattr 0 d system.posix_acl_default 0200000001000600ffffffff02000400e803000004000400ffffffff10000600ffffffff20000400ffffffff",
            "fs mknodat 0 d/g 0o100640 0 0", "fs mount tmpfs", "fs mount tmpfs", "fs mknod 2 lf 0o100644 0 0", "fs overlay 1 2",
            "fs open 3 . 0x10000",
            "fs setxattr 1 lf system.posix_acl_access 0200000001000600ffffffff02000400e803000004000400ffffffff10000600ffffffff20000400ffffffff",
        ],
        "procsysconf" =>
        [
            "fs mount proc", "fs open 0 sys/net/ipv4/conf/lo 0x10000", "fs open 0 sys/net/ipv4/conf/lo/route_localnet 0x2", "sock fwrite 1 31",
        ],
        "hostpart" => ["host setup", "host pipe 8 686921", "presave", "sock fread 8 1", "fork 1"],
        "hostfs" =>
        [
            "hostfs mount", "fs open 0 hfile 0x2", "sock fwrite 0 414243", "fs open 0 hdir 0x10000", "fs open 0 hdir/inner 0", "sock fread 2 1",
            "fs open 0 new.txt 0x42", "sock fwrite 3 6869", "fs symlink 0 sl hfile", "fs mkdir 0 newdir 0o755", "fs open 0 gone 0x42",
            "sock fwrite 4 64656164", "fs open 0 gone 0", "fs unlink 0 gone",
        ],
        "hostmmap" =>
        [
            "host setup", "host file 6 6162636465", "host mmap 6 1 shared", "host mmap 6 1 private", "host mwrite 0x7ffbf7fda000 7a7a", "fork 1",
        ],
        "netring" =>
        [
            "sock socket 17 3 768", "sock setopt 0 263 10 01000000", "sock setopt 0 263 5 00100000010000000008000002000000", "host mmap 0 1 shared",
            "host mwrite 0x7ffbf7fcb000 0100000041424344", "host mwrite 0x7ffbf7fcb800 0000000058",
        ],
        // A guest wireguard link saved while down (wgnetlink_golden_test.go).
        "netwg" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock socket 16 3 16",
            "sock bind 1 nl:0:0",
            "sock nl 0 16 1541 1 000000000000000000000000000000000800030077673000140012800e000100776972656775617264000000",
            "sock recvx 0 0 8192",
            "wg nl 1 WG 5 2 010100000800020077673000060006006cca000008000700070000002400030001010101010101010101010101010101010101010101010101010101010101011c010880b000008024000100ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59240002000909090909090909090909090909090909090909090909090909090909090909140004000200ca6d7f0000010000000000000000500009801c0000800600010002000000080002000a090000050003001800000030000080060001000a00000014000200fd0000000000000000000000000000000500030040000000080004000000000068000080240001005dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22200004000a00ca6e000000000000000000000000000000000000000100000000200009801c0000800600010002000000080002000a0901010500030020000000",
            "wg wgrecv 1",
            "sock nl 0 20 1029 3 0218000002000000080002000a090001080001000a090001",
            "sock recvx 0 0 8192",
            "sock close 0",
            "sock close 1",
            "wg keep",
        ],
        // Dynamic neighbor entries of a veth pair, one Incomplete with waiting datagrams (neighsave_golden_test.go).
        "netneigh" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 16 1541 1 000000000000000000000000000000000a0003007665746830000000340012800900010076657468000000002400028020000180000000000000000000000000000000000a0003007665746831000000",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 2 0218000002000000080002000a080001080001000a080001",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 3 0218000003000000080002000a080002080001000a080002",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 4 0218000003000000080002000a080003080001000a080003",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 5 0218000003000000080002000a080004080001000a080004",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 6 0218000003000000080002000a080005080001000a080005",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 7 00000000020000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 8 00000000030000000100000001000000",
            "sock recvx 0 0 8192",
            "sock socket 2 2 0",
            "sock setopt 1 1 25 766574683000",
            "sock socket 2 2 0",
            "sock bind 2 in:0.0.0.0:9",
            "sleep 10000000100",
            "sock send 1 0 6e656967682002 in:10.8.0.2:9",
            "sleep 1100",
            "sock send 1 0 6e656967682004 in:10.8.0.4:9",
            "sleep 1300",
            "sock send 1 0 6e656967682005 in:10.8.0.5:9",
            "sleep 46000000300",
            "sock send 1 0 6e656967682004 in:10.8.0.4:9",
            "sleep 1500",
            "sock nl 0 21 5 9 0218000003000000080002000a080004080001000a080004",
            "sock recvx 0 0 8192",
            "sleep 5500000700",
            "sock send 1 0 6e656967682003 in:10.8.0.3:9",
            "sleep 1900",
            "sock send 1 0 6e656967682009 in:10.8.0.9:9",
            "sleep 2100",
            "sock send 1 0 6e656967682009 in:10.8.0.9:9",
            "sleep 2300",
            "sock send 1 0 6e656967682005 in:10.8.0.5:9",
            "sleep 2500",
            "sock close 0",
        ],
        // Router solicitation of a veth pair (mcastsave_golden_test.go).
        "netrs" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 16 1541 1 000000000000000000000000000000000a0003007665746830000000340012800900010076657468000000002400028020000180000000000000000000000000000000000a0003007665746831000000",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 2 0218000002000000080002000a0a0001080001000a0a0001",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 3 0218000003000000080002000a0a0002080001000a0a0002",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 4 00000000020000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 5 00000000030000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 6 00000000030000000000000001000000",
            "sock recvx 0 0 8192",
            "sleep 1500000100",
            "sock close 0",
        ],
        // IGMPv1 timers and a scheduled IGMP report of a veth pair (mcastsave_golden_test.go).
        "netmcast" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 16 1541 1 000000000000000000000000000000000a0003007665746830000000340012800900010076657468000000002400028020000180000000000000000000000000000000000a0003007665746831000000",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 2 0218000002000000080002000a090001080001000a090001",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 3 0218000003000000080002000a090002080001000a090002",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 4 00000000020000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 5 00000000030000000100000001000000",
            "sock recvx 0 0 8192",
            "sleep 10000000100",
            "sock socket 2 2 0",
            "sock setopt 1 0 35 ef0102030a09000102000000",
            "sleep 1300",
            "sock socket 2 3 255",
            "sock setopt 2 1 25 766574683100",
            "sock send 2 0 4600002012340000010228980a090002e0000001940400001100eeff00000000 in:224.0.0.1:0",
            "sleep 10000001500",
            "sock close 0",
        ],
        // A veth pair saved while down, with static neighbors on veth0 (vethsave_golden_test.go).
        "netveth" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 16 1541 1 000000000000000000000000000000000a0003007665746830000000340012800900010076657468000000002400028020000180000000000000000000000000000000000a0003007665746831000000",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 2 0218000002000000080002000a080001080001000a080001",
            "sock recvx 0 0 8192",
            "sock nl 0 20 1029 3 0218000003000000080002000a080002080001000a080002",
            "sock recvx 0 0 8192",
            "sock nl 0 28 1029 4 020000000200000080000000080001000a0800020a0002000200000000020000",
            "sock recvx 0 0 8192",
            "sock nl 0 28 1029 5 020000000200000080000000080001000a0800090a0002000200000000090000",
            "sock recvx 0 0 8192",
            "sock close 0",
        ],
        "creds" =>
        [
            "sock pair 1 1 0", "sock setopt 1 1 16 01000000", "sock creds 0 0 1 0 0", "sock send 0 0 6162", "sock pair 1 2 0",
            "sock creds 2 0 1 0 0", "sock setopt 3 1 16 01000000", "sock send 2 0 63", "sock pair 1 5 0", "sock creds 4 0 1 0 0",
            "sock send 4 0 64", "sock socket 1 1 0", "sock setopt 6 1 16 01000000", "sock bind 6 un:@cl", "sock listen 6 2",
            "sock socket 1 1 0", "sock connect 7 un:@cl", "sock send 7 0 65", "fork 1",
        ],
        "fifo" =>
        [
            "fs mount tmpfs", "fs open 0 / 0x10000", "fs mknod 0 f1 0o10644 0 0", "fs open 0 f1 0x800", "fs open 0 f1 0x801",
            "sock fwrite 2 616263", "sock fread 1 1", "sock fwrite 2 6465", "fs mknod 0 f2 0o10600 0 0", "fs open 0 f2 0x800",
            "fs open 0 f2 0x801", "sock fwrite 4 78", "close 1 4", "fs mknod 0 f3 0o10600 0 0", "fs open 0 f3 0x800",
            "fs mknod 0 f4 0o10600 0 0", "fs open 0 f4 0x801", "fork 1",
        ],
        "procckptfds" =>
        [
            "fork 1", "fs mountprocckpt", "fs open 0 gvisor/checkpoint 0", "fs open 0 gvisor/fscheckpoint 0", "fs open 0 1/status 0",
            "sock fread 2 5", "fs open 0 1/mem 0", "fs open 0 1/ns/net 0",
        ],
        // KernelFSCheckpointGoldenTests (Go kernelFSCkptScript).
        "fsckpt" => ["fs pmount /", "fs open 0 a 0x42", "sock fwrite 0 68656c6c6f", "fs mkdir 0 d 0o750", "fs symlink 0 d/l ../a", "fs mknod 0 p 0o10640 0 0", "fs mknod 0 n 0o20600 1 3"],
        "empty" => [],
        // KernelFSCheckpointGoldenTests (Go kernelFSSplitScript).
        "fssplit" =>
        [
            "fs pmount /", "fs open 0 a 0x42", "sock fwrite 0 6869", "fs pmount /data", "fs open 1 b 0x42", "sock fwrite 1 6a6b6c",
            "fs open 0 / 0x10000", "fs open 1 / 0x10000",
        ],
        _ => throw new ArgumentException(name),
    };

    /// <summary>
    /// The restore script of a scenario whose output lines do not name
    /// their operation kind, or null to replay the golden lines.
    /// </summary>
    public static string[]? RestoreScript(string name) => name switch
    {
        "sockets" =>
        [
            "sock recv 1 0 16", "sock recv 1 0 16", "sock recv 0 0 16", "sock recv 3 0 16", "sock recv 3 0 16",
            "sock recv 3 0 16", "sock send 3 0 01", "sock recv 2 0 16", "sock send 2 0 99", "sock getopt 3 1 16 4",
            "sock recv 5 0 16", "sock getopt 5 1 7 4", "sock send 4 0 cc", "sock recv 5 0 16", "sock type 6",
            "sock name 6", "sock send 0 0 0102", "close 2 1", "sock recv 1 0 16", "sock close 1", "sock ready 0",
            "sock recv 0 0 16",
        ],
        "rights" =>
        [
            "sock recv 1 0 16 64", "sock fread 6 16", "sock fwrite 7 6a6b", "sock fread 6 16", "sock recv 4 0 16 64",
            "sock recv 4 0 16 20", "sock recv 5 0 16 64", "sock send 8 0 7a", "sock recv 1 0 16", "sock send 10 0 7b",
            "sock recv 3 0 16", "close 1 7", "sock ready 6",
        ],
        "bound" =>
        [
            "sock accept 0 0", "sock send 1 0 7878", "sock recv 7 0 16", "sock recv 2 0 16", "sock socket 1 2 0",
            "sock send 8 0 6d un:@abs", "sock recv 2 0 16", "sock recv 5 0 16", "sock send 8 0 6e un:/d1", "sock recv 5 0 16",
            "sock bind 8 un:@abs", "sock name 6", "sock name 0", "sock socket 1 5 0", "sock connect 9 un:@seq", "sock accept 4 0",
            "sock close 2", "sock bind 8 un:@abs", "sock send 6 0 6f un:@abs", "sock recv 8 0 16",
        ],
        "soerror" => ["sock ready 1", "sock getopt 1 1 4 4", "sock getopt 1 1 4 4", "sock recv 1 0 16"],
        "keys" =>
        [
            "key lookup 1 -3", "key lookup 2 -3", "key join 1 work", "key lookup 1 -3", "key join 2 -", "key lookup 2 -3",
            "key lookup 1 256",
        ],
        "netudp" =>
        [
            "sock recv 0 0 16", "sock name 1", "sock peer 1", "sock recvraw 2 0 64", "sock recvraw 2 0 64", "sock recvx 3 0 64",
            "sock recvx 3 0 64", "sock recv 0 0 16", "sock recv 0 0 16", "sock getopt 4 1 7 4", "sock recv 5 0 16",
            "sock send 1 0 7778", "sock recv 0 0 16", "sock send 4 0 79 in:127.0.0.1:2000", "sock recv 0 0 16",
        ],
        "ext4lite" =>
        [
            "sock fread 3 16", "fs getdents 4", "fs getdents 0", "fs stat 0 a.txt", "fs stat 0 b.txt", "fs stat 0 dev", "fs readlink 0 link",
            "sock fwrite 1 21", "sock fread 3 16", "fs stat 4 a.txt",
        ],
        "nettcp" =>
        [
            "sock type 0", "sock type 1", "sock type 2", "sock type 3", "sock type 4", "sock type 5", "sock type 6",
            "sock type 7", "sock recv 2 0 16", "sock recv 1 0 16", "sock send 1 0 6d6f7265", "settle", "sock recv 2 0 16",
            "sock send 2 0 6f6b", "settle", "sock recv 1 0 16", "sock recv 3 0 16", "sock recv 4 0 16", "sock send 4 0 6279",
            "settle", "sock recv 3 0 16", "sock close 4", "settle", "sock recv 3 0 16", "sock type 3", "sock accept 0 0",
            "sock recv 4 0 16", "sock send 4 0 65", "settle", "sock recv 5 0 16", "sock name 6", "sock getopt 7 6 1 4",
            "sock connect 7 in:127.0.0.1:3000", "settle", "sock accept 0 0", "sock send 7 0 6e6577", "settle",
            "sock recv 8 0 16", "sock close 1", "settle", "sock recv 2 0 16", "sock type 2", "sock close 2", "settle",
            "sock type 0",
        ],
        "pty" =>
        [
            "sock fread 1 16", "sock fread 0 16", "sock fread 1 16", "sock fread 2 16", "sock fwrite 1 7a0a", "sock fread 0 16",
            "sock ready 0", "sock ready 1", "close 1 0", "sock ready 1", "sock fread 1 16",
        ],
        "devtmpfs" =>
        [
            "fs getdents 0", "fs getdents 1", "fs readlink 0 fd", "fs readlink 0 ptmx", "fs readlink 0 link2", "fs stat 0 null2",
            "fs stat 0 sda9", "fs stat 0 shm", "fs stat 0 stdin", "fs stat 0 link2/x", "fs stat 1 ..",
        ],
        "sysfs" =>
        [
            "sock fread 2 16", "fs getdents 0", "fs getdents 1", "fs getdents 3", "fs stat 4 .", "fs stat 1 cpu0",
            "fs stat 0 class/net", "fs readlink 1 cpu0/subsystem",
        ],
        "procfs" => ["sock fread 3 16", "fs getdents 2", "fs stat 1 comm", "fs readlink 0 mounts", "fs stat 0 sys/net/core"],
        "host" => ["sock fread 5 16", "sock fread 5 16", "sock fread 6 16", "sock fwrite 6 78", "close 2 5"],
        "cgroupfs" =>
        [
            "sock fread 5 16", "fs getdents 1", "fs stat 1 cpu.shares", "fs stat 0 c1", "fs openat 1 cpu.shares 0", "sock fread 8 16",
            "fs openat 1 devices.list 0", "sock fread 9 64", "fs openat 1 pids.current 0", "sock fread 10 16",
            "fs openat 1 pids.max 0", "sock fread 11 16", "fs openat 0 job.id 0", "sock fread 12 16", "fs openat 1 job.id 0",
            "sock fread 13 16", "fs openat 1 cpuset.cpus 0", "sock fread 14 16", "fs mkdirat 0 c2 0o700", "fs stat 0 c2",
            "fs stat 0 c2/tasks", "fs openat 1 cgroup.procs 0", "sock fread 15 16", "exit 2 0", "wait 1 2 0x0",
            "fs openat 1 pids.current 0", "sock fread 16 16", "fs stat 1 tasks",
        ],
        "vfs" =>
        [
            "vfs wait 6 4", "sock fread 7 256", "fs openat 0 f2 0x42", "sock fread 7 256", "sock fwrite 5 78", "vfs wait 6 4",
            "sock fread 2 16", "vfs wait 6 4", "vfs lock 2 1 1 5 6", "vfs lock 2 1 0 25 26", "vfs flock 2 1 0", "vfs ctl 6 2 4 0 0",
            "vfs wait 6 4", "close 1 6", "close 1 7", "close 2 7", "sock fwrite 1 62",
        ],
        "procfds" =>
        [
            "fs readlink 2 0", "fs readlink 2 5", "sock fread 3 64", "sock fread 4 16", "sock fread 5 1", "sock fwrite 5 6a",
            "sock fread 5 16", "fs stat 2 0", "fs openat 2 1 0x1", "close 1 6", "fs stat 2 0",
        ],
        "gofer" =>
        [
            "sock fread 0 32", "sock fread 2 16", "sock fread 5 16", "fs getdents 1", "fs stat 1 f2", "fs readlink 1 ../sl", "sock fwrite 3 21",
            "fs openat 1 ../new.txt 0", "sock fread 6 16", "sock fwrite 4 21", "fs stat 1 ../newdir", "fs stat 1 ../gone",
        ],
        "gofervalidate" => ["sock fread 1 32", "sock fread 2 32", "fs stat 0 f2", "fs stat 0 ../file"],
        "goferdirect" =>
        [
            "sock fread 0 32", "sock fread 2 16", "sock fread 5 16", "fs stat 1 inner", "fs readlink 1 ../sl", "sock fwrite 3 21",
            "fs openat 1 ../new.txt 0", "sock fread 6 16", "sock fwrite 4 21", "fs stat 1 ../new.txt", "fs stat 1 ../gone",
        ],
        "whiteout" => ["fs stat 0 wh1", "fs mknodat 0 wh3 0o20000 0 0", "fs stat 0 wh2", "fs stat 0 wh3"],
        "eventfd" =>
        [
            "vfs wait 4 4", "sock fread 1 8", "sock fread 1 8", "sock fread 0 8", "sock send 3 0 6869", "vfs wait 4 4",
            "sock fwrite 1 0100000000000000", "sock fread 1 8", "kill 1 1 64", "sigreturn 1",
        ],
        "overlaymf" =>
        [
            "sock fread 0 16", "fs stat 2 low", "fs stat 2 new.txt", "sock fwrite 1 2b", "fs openat 2 new.txt 0",
            "sock fread 3 16", "fs openat 2 big 0x42", "sock fwrite 4 626967", "fs getdents 2",
        ],
        "overlay" =>
        [
            "sock fread 1 16", "sock fread 2 16", "fs getdents 0", "fs getdents 4", "fs stat 0 ro", "fs stat 0 dir/low",
            "fs stat 0 new.txt", "fs stat 0 gone", "fs stat 0 newdir", "fs readlink 0 lnk", "fs openat 0 ro 0x2",
            "sock fwrite 5 58", "fs openat 0 ro 0", "sock fread 6 16", "fs openat 0 . 0x10000", "fs getdents 7", "fs stat 4 low",
        ],
        "hosttty" =>
        [
            "sock fwrite 1 6869", "host ttyout 2", "host ttyin 7a7a", "sock fread 0 16", "sock ioctl 2 0x540f", "sock ioctl 0 0x5401",
            "sock ready 0", "close 1 0", "close 1 1", "close 1 2", "exit 2 0", "wait 1 2 0x0",
        ],
        "procnet" =>
        [
            "sock fread 1 4096", "fs getdents 0", "sock fread 2 4096", "sock fread 3 4096", "sock fread 4 4096", "sock fread 5 4096",
            "sock fread 6 4096", "sock fread 7 4096", "sock fread 8 4096", "sock fread 9 4096", "sock fread 10 4096", "fs stat 0 arp",
            "fs openat 0 ptype 0", "sock fread 11 4096", "exit 2 0", "wait 1 2 0x0", "fs stat 0 .",
        ],
        "neterrq" =>
        [
            "sock ready 0", "sock recv 0 0x2000 64 128", "sock getopt 0 1 4 4", "sock recv 0 0x2000 64 128", "sock recv 0 0x2000 64 128",
            "sock recv 1 0x2000 64 128", "sock getopt 1 1 4 4", "sock getopt 2 1 4 4", "sock recv 2 0x2000 64 128", "sock recv 2 0 64",
        ],
        "hostinet" =>
        [
            "sock name 0", "sock accept 0 0", "sock getopt 0 1 15 4", "sock ready 1", "sock recv 1 0 16", "sock ready 2", "vfs wait 3 4",
            "sock close 1",
        ],
        "signalfd" =>
        [
            "vfs wait 2 4", "sock fread 0 128", "sock fread 0 128", "sock ready 1", "kill 1 1 10", "vfs wait 2 4", "sock fread 0 128",
            "close 1 0", "kill 1 1 10", "sock fread 1 128",
        ],
        "procsys" =>
        [
            "sock fread 6 16", "fs getdents 0", "fs openat 1 nr_open 0", "sock fread 10 16", "fs openat 4 ip_forward 0", "sock fread 11 16",
            "fs openat 3 uuid 0", "sock fread 12 64", "fs openat 1 file-nr 0", "sock fread 13 64", "fs openat 2 max_user_namespaces 0",
            "sock fread 14 16", "fs openat 5 keep_addr_on_down 0", "sock fread 15 16", "fs openat 1 mount-max 0", "sock fread 16 16",
            "fs openat 4 tcp_rmem 0", "sock fread 17 64", "fs openat 4 ip_local_port_range 0", "sock fread 18 64",
            "fs openat 0 ../net/ipv6/conf/default/forwarding 0", "sock fread 19 16",
        ],
        "memdev" => ["sock fwrite 0 6869", "sock fread 1 4", "sock fwrite 2 6869", "sock fread 3 4", "fs stat 0 u", "close 1 0"],
        "sysvshm" =>
        [
            "ipc peek 1 5", "ipc poke 1 4a", "ipc peek 0 5", "ipc shmget 1234 0 0", "ipc shmget 1234 8192 0x7b6", "ipc shmat",
            "ipc peek 2 2", "exit 2 0", "wait 1 2 0x0",
        ],
        "cgroup2" =>
        [
            "sock fread 1 64", "sock fread 2 64", "sock fread 3 64", "sock fread 4 64", "fs getdents 0", "fs stat 0 cgroup.kill",
            "fs mkdirat 0 c2 0o755", "fs openat 0 c2/cgroup.events 0", "sock fread 5 64",
        ],
        "cgroup2ctl" =>
        [
            "sock fread 18 64", "sock fread 19 64", "sock fwrite 9 313530", "sock fwrite 17 383a3020726270733d6d6178",
            "sock fwrite 2 6d6178", "fs openat 0 c1 0x10000", "fs getdents 20", "fs openat 0 c1/memory.max 0",
            "sock fread 21 128", "fs openat 0 c1/memory.high 0", "sock fread 22 128", "fs openat 0 c1/memory.oom.group 0",
            "sock fread 23 128", "fs openat 0 c1/memory.min 0", "sock fread 24 128", "fs openat 0 c1/memory.low 0",
            "sock fread 25 128", "fs openat 0 c1/memory.swap.max 0", "sock fread 26 128", "fs openat 0 c1/memory.swap.high 0",
            "sock fread 27 128", "fs openat 0 c1/memory.swap.current 0", "sock fread 28 128",
            "fs openat 0 c1/memory.swap.peak 0", "sock fread 29 128", "fs openat 0 c1/memory.swap.events 0", "sock fread 30 128",
            "fs openat 0 c1/memory.events 0", "sock fread 31 128", "fs openat 0 c1/memory.events.local 0", "sock fread 32 128",
            "fs openat 0 c1/memory.current 0", "sock fread 33 128", "fs openat 0 c1/pids.max 0", "sock fread 34 128",
            "fs openat 0 c1/pids.current 0", "sock fread 35 128", "fs openat 0 c1/pids.peak 0", "sock fread 36 128",
            "fs openat 0 c1/pids.events.local 0", "sock fread 37 128", "fs openat 0 c1/cpu.max 0", "sock fread 38 128",
            "fs openat 0 c1/cpu.weight 0", "sock fread 39 128", "fs openat 0 c1/cpu.max.burst 0", "sock fread 40 128",
            "fs openat 0 c1/cpu.idle 0", "sock fread 41 128", "fs openat 0 c1/cpuset.cpus 0", "sock fread 42 128",
            "fs openat 0 c1/cpuset.mems 0", "sock fread 43 128", "fs openat 0 c1/cpuset.cpus.effective 0", "sock fread 44 128",
            "fs openat 0 c1/cpuset.mems.effective 0", "sock fread 45 128", "fs openat 0 c1/io.weight 0", "sock fread 46 128",
            "fs openat 0 c1/io.max 0", "sock fread 47 128", "fs openat 0 c1/cgroup.controllers 0", "sock fread 48 128",
            "fs openat 0 cgroup.subtree_control 0", "sock fread 49 128",
        ],
        "cgroup2klog" =>
        [
            "klog dump", "klog emit 4 616674657220726573746f7265", "klog dump",
        ],
        "sysvsem" =>
        [
            "ipc semget1 1 0", "ipc semget1 1 1", "ipc semget1 1 2", "ipc semop 1 0 -5", "ipc semop 1 0 -1", "ipc semget1 1 0",
            "ipc semget 4321 0 0", "ipc semget 4321 3 0x7b6", "ipc msgstat 1", "ipc msgrcv 1 2 16", "ipc msgrcv 1 0 16",
            "ipc msgrcv 1 0 16", "ipc msgstat 1", "ipc msgget 777 0", "ipc msgsnd 1 9 7a", "ipc msgstat 1", "ipc msgstat 2",
            "ipc msgrcv 2 0 16",
        ],
        "procconf" =>
        [
            "fs getdents 0", "fs openat 0 lo/route_localnet 0", "sock fread 10 16", "fs openat 0 lo/rp_filter 0",
            "sock fread 11 16", "fs openat 0 lo/forwarding 0", "sock fread 12 16", "fs openat 0 lo/accept_local 0",
            "sock fread 13 16", "fs openat 0 lo/arp_ignore 0", "sock fread 14 16", "fs getdents 5", "fs openat 5 lo 0x10000",
            "fs getdents 15", "fs getdents 6", "fs getdents 7", "fs openat 7 bridge-nf-call-arptables 0", "sock fread 16 16",
            "fs openat 0 lo/rp_filter 0", "sock fread 17 16", "sock fread 9 16",
        ],
        "sysdev" =>
        [
            "sock fread 1 16", "fs getdents 0", "fs openat 0 operstate 0", "sock fread 6 16",
            "fs openat 0 statistics/rx_bytes 0", "sock fread 7 16", "fs openat 0 ifindex 0", "sock fread 8 16",
            "sock fread 3 32", "sock fread 4 8", "fs getdents 2", "fs openat 2 queue/scheduler 0", "sock fread 9 16", "fs getdents 5", "fs mkdirat 5 sub 0o755", "fs stat 5 sub",
            "fs getdents 5",
        ],
        "acl" =>
        [
            "fs getxattr 0 d/f system.posix_acl_access", "fs getxattr 0 d system.posix_acl_default",
            "fs getxattr 0 d/g system.posix_acl_access", "fs stat 0 d/g", "fs mknodat 0 d/h 0o100600 0 0",
            "fs getxattr 0 d/h system.posix_acl_access", "fs getxattr 1 lf system.posix_acl_access", "fs stat 1 lf",
        ],
        "procsysconf" => ["fs openat 0 route_localnet 0", "sock fread 2 16"],
        "hostpart" => ["sock fread 8 16", "sock fread 8 16"],
        "hostfs" =>
        [
            "sock fread 0 32", "sock fread 2 16", "sock fread 5 16", "fs readlink 1 ../sl", "sock fwrite 3 21", "fs openat 1 ../new.txt 0",
            "sock fread 6 16", "sock fwrite 4 21", "fs stat 1 ../gone", "fs openat 1 inner 0", "sock fread 7 16", "fs openat 1 ../newdir 0x10000",
        ],
        "hostmmap" =>
        [
            "host mread 0x7ffbf7fdb000 5", "host mread 0x7ffbf7fda000 5", "host mwrite 0x7ffbf7fdb000 5959", "host mread 0x7ffbf7fdb000 5", "sock fread 6 16",
        ],
        "netring" =>
        [
            "host mread 0x7ffbf7fcb000 8", "host mread 0x7ffbf7fcb800 5", "host mwrite 0x7ffbf7fcb000 00000000", "host mread 0x7ffbf7fcb000 8",
            "sock getopt 0 263 6 8", "sock close 0",
        ],
        "netwg" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock socket 16 3 16",
            "sock bind 1 nl:0:0",
            "wg nl 1 WG 769 1 000100000800020077673000",
            "wg wgrecv 1",
            "wg wgrecv 1",
            "sock nl 0 18 1 2 00000000020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 3 00000000020000000100000001000000",
            "sock recvx 0 0 8192",
            "sock socket 2 2 0",
            "sock bind 2 in:0.0.0.0:51820",
            "wg nl 1 WG 769 4 000100000800020077673000",
            "wg wgrecv 1",
            "wg wgrecv 1",
            "wg keep",
        ],
        // Dumps the neighbors as the restored timers run (neighsave_golden_test.go).
        "netneigh" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 30 769 1 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sleep 2700",
            "sock nl 0 20 1029 2 0218000003000000080002000a080009080001000a080009",
            "sock recvx 0 0 8192",
            "sleep 1500001700",
            "sock nl 0 30 769 3 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sleep 2500001900",
            "sock nl 0 30 769 4 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sleep 3000002100",
            "sock nl 0 30 769 5 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
            "sock recv 2 0 64",
        ],
        "netrs" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 26 769 1 0a0000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
        ],
        "netmcast" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 26 769 1 0a0000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
        ],
        "netveth" =>
        [
            "sock socket 16 3 0",
            "sock bind 0 nl:0:0",
            "sock nl 0 30 769 1 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 2 00000000020000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 16 5 3 00000000030000000100000001000000",
            "sock recvx 0 0 8192",
            "sock nl 0 30 769 4 020000000000000000000000",
            "sock recvx 0 0 8192",
            "sock recvx 0 0 8192",
        ],
        "creds" =>
        [
            "sock recv 1 0 16 64", "sock recv 1 0 16 64", "sock recv 3 0 16 64", "sock recv 3 0 16 64", "sock recv 5 0 16 64",
            "sock setopt 5 1 16 01000000", "sock send 4 0 66", "sock recv 5 0 16 64", "sock accept 6 0", "sock recv 8 0 16 64",
            "sock getopt 8 1 16 4", "sock peercred 8", "sock peercred 7", "sock send 0 0 67", "sock recv 1 0 16 64", "exit 2 0",
            "wait 1 2 0x0",
        ],
        "fifo" =>
        [
            "sock ready 1", "sock ready 2", "sock fread 1 16", "sock fread 1 16", "sock ready 3", "sock fread 3 16",
            "sock ready 4", "fs openat 0 f3 0x801", "sock ready 4", "sock fwrite 5 7a", "sock fread 4 16", "fs openat 0 f1 0x800",
            "sock fwrite 2 7071", "sock fread 6 1", "sock fread 1 16", "close 1 2", "sock ready 1", "exit 2 0", "wait 1 2 0x0",
            "sock ready 1", "fs stat 0 f1", "fs stat 0 f3",
        ],
        "procckptfds" => ["sock fread 0 16", "sock fread 1 16", "sock fread 2 8", "sock fread 3 8", "sock fread 4 8", "close 1 0"],
        _ => null,
    };

    /// <summary>
    /// Runs one script line (Go: kernelSaveOp). "sock op" lines run a socket
    /// operation on task 1; the first one maps the scratch buffer.
    /// </summary>
    public static void Op(KernelTestFixture f, ref SockTestFixture? sf, string line)
    {
        // Go's kernelgolden binary registers the generic netlink families
        // in init.
        Gvx.Sentry.Socket.Netlink.Genetlink.Genetlink.Register();
        Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.Wireguard.Register();
        if (line.StartsWith("key ", StringComparison.Ordinal))
        {
            KeyOp(f, line[4..]);
            return;
        }
        if (line == "settle")
        {
            Settle(f);
            return;
        }
        if (line == "presave")
        {
            // A save that the kernel resumes from; its output is dropped.
            f.Quiesce();
            Save(f, false);
            f.K.BeforeResume(f.K.SupervisorContext());
            return;
        }
        if (line == "pty open")
        {
            PtyOpen(f);
            return;
        }
        if (line.StartsWith("klog ", StringComparison.Ordinal))
        {
            KlogOp(f, line[5..]);
            return;
        }
        if (line.StartsWith("fs ", StringComparison.Ordinal))
        {
            KernelSaveFs.Op(f, line[3..]);
            return;
        }
        if (line.StartsWith("host ", StringComparison.Ordinal))
        {
            KernelSaveHost.Op(f, line[5..]);
            return;
        }
        if (line.StartsWith("hostfs ", StringComparison.Ordinal))
        {
            KernelSaveHostfs.Op(f, line[7..]);
            return;
        }
        if (line.StartsWith("ext4 ", StringComparison.Ordinal))
        {
            KernelSaveExt4.Op(f, line[5..]);
            return;
        }
        if (line.StartsWith("gofer ", StringComparison.Ordinal))
        {
            KernelSaveGofer.Op(f, line[6..]);
            return;
        }
        if (line.StartsWith("ipc ", StringComparison.Ordinal))
        {
            KernelSaveIpc.Op(f, line[4..]);
            return;
        }
        if (line.StartsWith("vfs ", StringComparison.Ordinal))
        {
            KernelSaveVfs.Op(f, line[4..]);
            return;
        }
        if (line.StartsWith("landlock ruleset ", StringComparison.Ordinal))
        {
            // A live ruleset that nothing releases.
            f.K.VFS().NewLandlockRuleset(Convert.ToUInt64(line["landlock ruleset ".Length..], 16));
            return;
        }
        if (line.StartsWith("wg ", StringComparison.Ordinal))
        {
            WgOp(f, ref sf, line[3..]);
            return;
        }
        if (!line.StartsWith("sock ", StringComparison.Ordinal))
        {
            if (line.StartsWith("sleep ", StringComparison.Ordinal))
            {
                // The bubble's clock advances only once every goroutine is
                // idle, such as one that delivers veth packets.
                f.Quiesce();
            }
            f.Op(line);
            return;
        }
        sf ??= new SockTestFixture(f);
        sf.Op(line[5..]);
    }

    /// <summary>
    /// Runs a "wg" line of the netwg scenario (Go: the kernelSaveExtraOp of
    /// wgnetlink_golden_test.go). "keep" holds the device's peers alive in
    /// Go, against finalizers outside the bubble; the port needs nothing.
    /// </summary>
    private static void WgOp(KernelTestFixture f, ref SockTestFixture? sf, string line)
    {
        if (line == "keep")
        {
            return;
        }
        sf ??= new SockTestFixture(f);
        sf.WgFamily = Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.Wireguard.Family.ID();
        if (line.StartsWith("wgrecv ", StringComparison.Ordinal))
        {
            WgNetlinkGoldenTests.WgRecv(sf, line);
            return;
        }
        sf.Op(line);
    }

    /// <summary>
    /// Waits until the tasks and the TCP processors are idle and the timers
    /// due now have run (Go: synctest.Wait in the bubble).
    /// </summary>
    private static void Settle(KernelTestFixture f)
    {
        for (int i = 0; i < 2; i++)
        {
            f.Quiesce();
            if (f.K.RootNetworkNamespace()?.Stack() is Gvx.Sentry.Socket.Netstack.Stack ns)
            {
                Gvx.Tcpip.Transport.Tcp.TcpProtocol.FromStack(ns.TcpipStack).Dispatcher.Quiesce();
            }
            f.Sched?.Sleep(0, f.Quiesce);
        }
    }

    // The devpts mount of each fixture, and the number of terminals each
    // has opened (Go kernelPts and kernelPtys).
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, PtyState> s_ptys = new();

    private sealed class PtyState
    {
        public Gvx.Sentry.Vfs.Mount? Mnt;
        public int Count;
    }

    /// <summary>
    /// Opens a pseudoterminal on a disconnected devpts mount for task 1 (Go
    /// kernelPtyOpen): the master, then the replica, and prints both.
    /// </summary>
    private static void PtyOpen(KernelTestFixture f)
    {
        f.Out.Add("> pty open");
        Gvx.Sentry.Vfs.VirtualFilesystem vfsObj = f.K.VFS();
        PtyState st = s_ptys.GetOrCreateValue(f);
        if (st.Mnt is null)
        {
            vfsObj.MustRegisterFilesystemType(Gvx.Sentry.Fsimpl.Devpts.Devpts.Name, new Gvx.Sentry.Fsimpl.Devpts.FilesystemType(),
                new Gvx.Sentry.Vfs.RegisterFilesystemTypeOptions { AllowUserMount = true });
            Errors.Errno merr = vfsObj.MountDisconnected(f.K.SupervisorContext(), f._creds, "", Gvx.Sentry.Fsimpl.Devpts.Devpts.Name,
                new Gvx.Sentry.Vfs.MountOptions(), out st.Mnt);
            if (merr != Errors.Errno.NOERRNO)
            {
                throw new InvalidOperationException($"MountDisconnected: {merr}");
            }
        }
        int idx = st.Count++;
        Gvx.Sentry.Vfs.Mount mnt = st.Mnt!;
        string output = "";
        f.Run(1, t =>
        {
            var root = new Gvx.Sentry.Vfs.VirtualDentry(mnt, mnt.Root());
            int Open(string path)
            {
                var pop = new Gvx.Sentry.Vfs.PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(path)) };
                var opts = new Gvx.Sentry.Vfs.OpenOptions { Flags = (uint)(Abi.Linux.O_RDWR | Abi.Linux.O_NONBLOCK) };
                Errors.Errno err = vfsObj.OpenAt(t, t.Credentials(), ref pop, ref opts, out Gvx.Sentry.Vfs.FileDescription? file);
                if (err != Errors.Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"OpenAt({path}): {err}");
                }
                try
                {
                    err = t.NewFDFrom(0, file!, default, out int fd);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"NewFDFrom: {err}");
                    }
                    return fd;
                }
                finally
                {
                    file!.DecRef(t);
                }
            }
            int m = Open("ptmx");
            int r = Open(idx.ToString(System.Globalization.CultureInfo.InvariantCulture));
            output = $"{m} {r}";
        });
        f.Out.Add("= " + output);
    }

    // The next key ID of KeyReader (Go kernelKeyNext); Build starts it at 0x100.
    private static uint s_keyNext;

    /// <summary>
    /// Returns s_keyNext as a little-endian int32 for each 4 bytes read,
    /// then increments it (Go kernelKeyReader).
    /// </summary>
    private sealed class KeyReader : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            for (int i = 0; i + 4 <= buffer.Length; i += 4)
            {
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer[i..], s_keyNext++);
            }
            return buffer.Length;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Runs one key operation on a task (Go kernelKeyOp): "join tid desc"
    /// ("-" for an anonymous keyring) or "lookup tid id".
    /// </summary>
    // Go: kernelKlogOp. "emit <level> <hex>" appends a kernel record, "mem
    // <n>" sets the reported memory, and "dump" prints the ring and the
    // reported memory.
    private static void KlogOp(KernelTestFixture f, string line)
    {
        f.Out.Add("> klog " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        string output;
        switch (fs[0])
        {
            case "emit":
                Gvx.Sentry.Kernel.KernelLog log = f.K.KernelLog();
                log.Emit(Gvx.Sentry.Kernel.KernelLogConsts.LogFacilityKern, int.Parse(fs[1], inv), Convert.FromHexString(fs[2]));
                output = log.NextSeq().ToString(inv);
                break;
            case "mem":
                f.K.SetReportedMemory(Convert.ToUInt64(fs[1], 16));
                output = "0";
                break;
            case "dump":
                bool ok = f.K.ReportedMemory(out ulong mem);
                output = $"mem={mem}/{(ok ? "true" : "false")} buflen={f.K.KernelLogBufLen()}";
                if (f.K.LookupKernelLog() is { } l)
                {
                    output += $" first={l.FirstSeq()} next={l.NextSeq()} clear={l.ClearSeq()}";
                    for (ulong seq = l.FirstSeq(); seq < l.NextSeq(); seq++)
                    {
                        if (l.Lookup(seq, out Gvx.Sentry.Kernel.KernelLogRecord r))
                        {
                            output += $" {r.Seq}:{r.Facility}:{r.Level}:{r.Time}:{Convert.ToHexStringLower(r.Text)}";
                        }
                    }
                }
                break;
            default:
                throw new InvalidOperationException($"unknown klog op {line}");
        }
        f.Out.Add("= " + output);
    }

    private static void KeyOp(KernelTestFixture f, string line)
    {
        f.Out.Add("> key " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string output = "";
        f.Run(int.Parse(fs[1], System.Globalization.CultureInfo.InvariantCulture), t =>
        {
            using IDisposable scope = Rand.UseLocalReader(new KeyReader());
            Gvx.Sentry.Kernel.Auth.Key? key;
            Errors.Errno err;
            switch (fs[0])
            {
                case "join":
                    err = t.JoinSessionKeyring(fs[2] == "-" ? null : System.Text.Encoding.UTF8.GetBytes(fs[2]), out key);
                    break;
                case "lookup":
                    err = t.LookupKey(new Gvx.Sentry.Kernel.Auth.KeySerial(int.Parse(fs[2], System.Globalization.CultureInfo.InvariantCulture)), out key);
                    break;
                default:
                    throw new InvalidOperationException($"unknown key op {line}");
            }
            output = err != Errors.Errno.NOERRNO
                ? (-(long)Gvx.Sentry.Kernel.Task.ExtractErrno(err)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                : $"{key!.ID.Value} 0x{key.Permissions().Value:x} {GoText.Quote(key.Description)} {key.KUID.Value} {key.KGID.Value}";
        });
        f.Out.Add("= " + output);
    }

    /// <summary>
    /// A random source of zeros (Go kernelZeroReader), or of another fixed
    /// byte (Go kernelOnesReader).
    /// </summary>
    internal sealed class ZeroStream(byte fill = 0) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            buffer.Fill(fill);
            return buffer.Length;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>The context of a restore of a scenario's checkpoint (Go kernelRestoreContext).</summary>
    public static Func<IContext, IContext> RestoreContext(string name)
    {
        // The gofer trees as the scenario's save leaves them; built now,
        // before the restore starts.
        Func<IContext, IContext> gofer = KernelSaveGofer.RestoreContext(name, Script(name));
        Func<IContext, IContext> hostfs = KernelSaveHostfs.RestoreContext(name, Script(name));
        return ctx => hostfs(gofer(KernelSaveHost.RestoreContext(Script(name), KernelSaveFs.PrivateRestoreContext(Script(name), KernelSaveExt4.RestoreContext(name, Script(name), ctx)))));
    }

    /// <summary>Builds the fixture of a scenario and runs its script; dispose the scope after use.</summary>
    public static KernelTestFixture Build(string name, out IDisposable randomScope)
    {
        randomScope = Rand.UseLocalReader(new ZeroStream());
        s_keyNext = 0x100;
        KernelSaveHostfs.PinStagedNames(name);
        KernelSaveIpc.Reset();
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        // IPv4 ICMP errors need a nonzero header ID, which a random source of
        // zeros never gives (Go kernelLoSecureRNG).
        Stream? secureRNG = name is "neterrq" or "netmcast" or "netrs" ? new ZeroStream(1) : null;
        Func<Gvx.Sentry.Kernel.Auth.UserNamespace, Gvx.Sentry.Inet.Namespace>? netns = KernelSaveNet.HasNet(name) ? userNS => KernelSaveNet.LoNetNS(userNS, f.Sched!, secureRNG, KernelSaveNet.Protocols(name)) : null;
        if (name == "hostinet")
        {
            netns = KernelSaveNet.HostinetNetNS;
        }
        f.Init(new KernelTestOptions { FeatureSet = ProcfsScenario.FeatureSet(), NetNS = netns });
        SockTestFixture? sf = null;
        foreach (string line in Script(name))
        {
            Op(f, ref sf, line);
        }
        f.Quiesce();
        return f;
    }

    /// <summary>Pauses the kernel and returns its SaveTo output.</summary>
    public static byte[] Save(KernelTestFixture f, bool graphEngine)
    {
        f.K.Pause();
        try
        {
            var w = new MemoryStream();
            KernelSaveExt4.FreezeDiskClocks(f);
            f.K.SaveTo(f.K.SupervisorContext(), w, graphEngine, vfsOpts: KernelSaveGofer.SaveOptions(f));
            return w.ToArray();
        }
        finally
        {
            f.K.Unpause();
        }
    }

    /// <summary>Builds the fixture of a scenario and returns its SaveTo output.</summary>
    public static byte[] Save(string name, bool graphEngine)
    {
        KernelTestFixture f = Build(name, out IDisposable scope);
        using (scope)
        {
            return Save(f, graphEngine);
        }
    }
}
