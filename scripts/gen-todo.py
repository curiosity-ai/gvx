"""Generate the package checklist section of TODO.md from the Go import graph.

Usage: python3 scripts/gen-todo.py > /tmp/pkgs.md
Packages are grouped by dependency level (0 = imports no gvx package), so
porting in level order never needs an unported dependency. Status comes from
PORTED below; update it when a package lands.
"""
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
REF = os.path.join(ROOT, ".references")
P = "z.gfire.dev/gvx/"

# Package path -> C# location. "partial" marks packages only partly ported.
PORTED = {
    "pkg/sentry/fsimpl/gofer": "Gvx.Sentry/Fsimpl/Gofer/ (lisafs and directfs modes, save and restore through the state model)",
    "pkg/bits": "Gvx.Base/Bits.cs",
    "pkg/bitmap": "Gvx.Base/Bitmap.cs",
    "pkg/hostarch": "Gvx.Base/HostArch/",
    "pkg/abi/linux/errno": "Gvx.Base/Errors/Errno.g.cs",
    "pkg/errors/linuxerr": "Gvx.Base/Errors/LinuxErr.cs",
    "pkg/errors": "Gvx.Base/Errors/LinuxErr.cs (Errno replaces errors.Error)",
    "pkg/tcpip/checksum": "Gvx.Base/Tcpip/Checksum.cs",
    "pkg/erofs": "Gvx.Erofs/",
    "pkg/marshal": "Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)",
    "pkg/marshal/primitive": "Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)",
    "pkg/abi/sentry": "Gvx.Abi/Generated/Sentry (1 constant)",
    "pkg/abi/gasket": "Gvx.Abi/Generated/Gasket (4 structs, Ioctl type), Gvx.Abi/Gasket/Gasket.cs (ioctls, Ioctl.ToString)",
    "pkg/abi/tpu": "Gvx.Abi/Generated/Tpu (14 constants), Gvx.Abi/Tpu/Tpu.cs (interrupt maps)",
    "pkg/abi/ib": "Gvx.Abi/Generated/Ib (163 constants, 6 structs), Gvx.Abi/Ib/Ib.cs (RDMAVerbsIoctl, sizes)",
    "pkg/abi/nvgpu": "Gvx.Abi/Generated/Nvgpu (555 constants, 174 structs, 188 accessors), Gvx.Abi/Nvgpu/Nvgpu.cs (interfaces, 12 hand-ported methods, sizes)",
    "pkg/abi/linux": "Gvx.Abi/Generated and Gvx.Abi/Linux.*.cs (TaskSize host probing moves to the platform layer)",
    "pkg/abi": "Gvx.Abi/Flag.cs, Gvx.Abi/OS.cs",
    "pkg/safemem": "Gvx.Memory/Block.cs, BlockSeq.cs, IO.cs",
    "pkg/usermem": "Gvx.Memory/Usermem/",
    "pkg/waiter": "Gvx.Base/Waiter/Waiter.cs",
    "pkg/context": "Gvx.Base/Context/Context.cs",
    "pkg/buffer": "Gvx.Buffer/",
    "pkg/tcpip/seqnum": "Gvx.Tcpip/Seqnum/Seqnum.cs",
    "pkg/tcpip/hash/jenkins": "Gvx.Tcpip/Hash/Jenkins/Sum32.cs",
    "pkg/rand": "Gvx.Base/Rand/Rand.cs",
    "pkg/ringdeque": "Gvx.Base/Ringdeque/",
    "pkg/binary": "Gvx.Base/Binary/Binary.cs",
    "pkg/cleanup": "Gvx.Base/Cleanup.cs",
    "pkg/fspath": "Gvx.Base/Fspath/",
    "pkg/linewriter": "Gvx.Base/Linewriter/Writer.cs",
    "pkg/pool": "Gvx.Base/Pool.cs",
    "pkg/ilist": "Gvx.Base/Ilist/List.cs",
    "pkg/log": "Gvx.Base/Log/",
    "pkg/ipset": "Gvx.Sentry/Ipset/",
    "pkg/tcpip/nftables": "Gvx.Sentry/Tcpip/Nftables/",
    "pkg/sentry/fsimpl/lock": "Gvx.Sentry/Fsimpl/Lock/",
    "pkg/tcpip/network/ipv6": "Gvx.Tcpip/Network/Ipv6/",
    "pkg/tcpip/transport/packet": "Gvx.Tcpip/Transport/Packet/",
    "pkg/tcpip/transport/udp": "Gvx.Tcpip/Transport/Udp/",
    "pkg/tcpip/transport/icmp": "Gvx.Tcpip/Transport/Icmp/",
    "pkg/tcpip/transport/raw": "Gvx.Tcpip/Transport/Raw/",
    "internal/xsys/unix": "replaced by targeted P/Invoke in Gvx.Interop.Posix (add calls as ports need them)",
    "runsc/config": "Gvx.Runsc/Config/",
    "pkg/sentry/fscheckpoint": "Gvx.Sentry/Fscheckpoint/",
    "pkg/sentry/fsmetric": "Gvx.Sentry/Fsmetric/",
    "pkg/coverage": "Gvx.Base/Coverage/ (default build; kcov needs Go compiler coverage counters)",
    "pkg/flipcall": "Gvx.Gofer/Flipcall/",
    "pkg/p9": "Gvx.Gofer/P9/ (this fork's p9 holds only type helpers)",
    "pkg/sentry/usage": "Gvx.Sentry/Usage/",
    "pkg/sentry/kernel/futex": "Gvx.Sentry/Kernel/Futex/",
    "pkg/syncevent": "Gvx.Base/Syncevent/",
    "pkg/ring0/pagetables": "Gvx.Platform/",
    "pkg/tcpip/network/ipv4": "Gvx.Tcpip/Network/Ipv4/",
    "pkg/tcpip/header/parse": "Gvx.Tcpip/Header/Parse/",
    "pkg/tcpip/link/channel": "Gvx.Tcpip/Link/Channel/",
    "pkg/tcpip/link/loopback": "Gvx.Tcpip/Link/Loopback/",
    "pkg/tcpip/link/pipe": "Gvx.Tcpip/Link/Pipe/",
    "pkg/tcpip/link/nested": "Gvx.Tcpip/Link/Nested/",
    "pkg/tcpip/link/waitable": "Gvx.Tcpip/Link/Waitable/",
    "pkg/tcpip/link/muxed": "Gvx.Tcpip/Link/Muxed/",
    "pkg/tcpip/link/ethernet": "Gvx.Tcpip/Link/Ethernet/",
    "pkg/tcpip/link/packetsocket": "Gvx.Tcpip/Link/Packetsocket/",
    "pkg/tcpip/link/qdisc": "Gvx.Tcpip/Link/Qdisc/",
    "pkg/tcpip/link/qdisc/fifo": "Gvx.Tcpip/Link/Qdisc/Fifo/",
    "pkg/tcpip/link/sniffer": "Gvx.Tcpip/Link/Sniffer/",
    "pkg/tcpip/link/veth": "Gvx.Tcpip/Link/Veth/",
    "pkg/tcpip/link/stopfd": "Gvx.Tcpip/Link/Stopfd/",
    "pkg/tcpip/transport/internal/network": "Gvx.Tcpip/Transport/Internal/Network/",
    "pkg/tcpip/transport/internal/noop": "Gvx.Tcpip/Transport/Internal/Noop/",
    "pkg/hostsyscall": "Gvx.Host/Hostsyscall/",
    "pkg/sighandling": "Gvx.Host/Sighandling/",
    "pkg/coretag": "Gvx.Host/Coretag/",
    "pkg/eventfd": "Gvx.Host/Eventfd/",
    "runsc/coretagprime": "Gvx.Runsc/Coretagprime/",
    "pkg/sentry/hostmm": "Gvx.Sentry/Hostmm/",
    "pkg/control/api": "Gvx.Control/",
    "pkg/control/client": "Gvx.Control/",
    "pkg/sentry/seccheck": "Gvx.Sentry/Seccheck/",
    "pkg/sentry/seccheck/sinks/null": "Gvx.Sentry/Seccheck/",
    "pkg/sentry/seccheck/sinks/remote": "Gvx.Sentry/Seccheck/",
    "pkg/sentry/seccheck/sinks/remote/wire": "Gvx.Sentry/Seccheck/",
    "pkg/prometheus": "Gvx.Prometheus/",
    "pkg/ebpf": "Gvx.Abi/Ebpf/",
    "pkg/sentry/checkpoint": "Gvx.Sentry/Checkpoint/",
    "pkg/sentry/socket/netlink/port": "Gvx.Sentry/Socket/Netlink/Port/",
    "pkg/sentry/devices/nvproxy/nvconf": "Gvx.Sentry/Devices/Nvproxy/Nvconf/",
    "pkg/sentry/devices/tpuproxy": "Gvx.Sentry/Devices/Tpuproxy/ (TPUv4 and TPUv5 registration, seccomp rules)",
    "pkg/sentry/devices/tpuproxy/util": "Gvx.Sentry/Devices/Tpuproxy/Tpuproxy.cs (Util)",
    "runsc/cmd/sentry/sentrycmd": "Gvx.Runsc/Cmd/Sentry/Sentrycmd/",
    "pkg/gomaxprocs": "Gvx.Base/Gomaxprocs/",
    "pkg/sentry/platform/systrap/rseqarea": "Gvx.Sentry/Platform/Systrap/Rseqarea/",
    "runsc/version": "Gvx.Runsc/",
    "runsc/sandbox/bpf": "Gvx.Runsc/",
    "runsc/boot/pprof": "Gvx.Runsc/ (no-op, as upstream)",
    "runsc/boot/procfs": "Gvx.Runsc/",
    "runsc/gofer/net/egressfilter": "Gvx.Runsc/",
    "runsc/mitigate": "Gvx.Runsc/",
    "runsc/flag": "Gvx.Runsc/",
    "pkg/gvx/tuning": "Gvx.Base/Tuning/",
    "pkg/gvx/hostcerts": "Gvx.Runsc/Hostcerts/",
    "pkg/hostos": "Gvx.Host/Hostos/",
    "pkg/fd": "Gvx.Host/Fd/",
    "pkg/rawfile": "Gvx.Host/Rawfile/",
    "pkg/memutil": "Gvx.Host/Memutil/",
    "pkg/fdnotifier": "Gvx.Host/Fdnotifier/",
    "pkg/fsutil": "Gvx.Host/Fsutil/",
    "pkg/fdchannel": "Gvx.Host/Fdchannel/",
    "pkg/metric": "Gvx.Metric/",
    "pkg/eventchannel": "Gvx.Metric/Eventchannel/",
    "pkg/shim/v1/runtimeoptions": "Gvx.Shim/",
    "pkg/shim/v1/extension": "Gvx.Shim/",
    "pkg/shim/v1/taskserver": "Gvx.Shim/",
    "pkg/shim/v1/runsccmd": "Gvx.Shim/V1/Runsccmd/ (go-runc subset in Gvx.Shim/GoRunc/)",
    "pkg/shim/v1/utils": "Gvx.Shim/V1/Utils/",
    "pkg/shim/v1/proc": "Gvx.Shim/V1/Proc/ (containerd console, fifo, mount, errdefs subset in Gvx.Shim/Containerd/)",
    "pkg/shim/v1/runsc": "Gvx.Shim/V1/Runsc/ (containerd reaper, cgroups, mount, shutdown subset in Gvx.Shim/Containerd/)",
    "cmd/containerd-shim-gvx-v2": "tools/Gvx.Gvxshim.Cli/",
    "pkg/shim/v1": "Gvx.Shim/V1/ (containerd pkg/shim framework and events publisher in Gvx.Shim/Containerd/)",
    "pkg/shim/v1/plugin": "Gvx.Shim/V1/Plugin/",
    "shim/v1/cli": "Gvx.Shim/V1/Cli/",
    "shim": "tools/Gvx.ShimRunsc.Cli/",
    "pkg/unet": "Gvx.Urpc/Unet/",
    "pkg/urpc": "Gvx.Urpc/",
    "pkg/sentry/kernel/auth": "Gvx.Sentry/Kernel/Auth/",
    "pkg/sentry/memmap": "Gvx.Sentry/Memmap/",
    "pkg/tcpip/stack/gro": "Gvx.Tcpip/Stack/Gro/",
    "pkg/tcpip/network/arp": "Gvx.Tcpip/Network/Arp/",
    "pkg/tcpip/network/internal/fragmentation": "Gvx.Tcpip/Network/Internal/Fragmentation/",
    "pkg/tcpip/network/internal/multicast": "Gvx.Tcpip/Network/Internal/Multicast/",
    "pkg/eventchannel/eventchannel_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/metric/metric_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/arch/registers_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/control/control_api_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/control/tpu_control_proto_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/kernel/memevent/memory_events_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/kernel/uncaught_signal_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/pgalloc/pgalloc_metadata_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/seccheck/points/points_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/socket/netstack/events_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/strace/strace_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/unimpl/unimplemented_syscall_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/vfs/events_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/shim/v1/taskserver/task_server_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "sandboxexec/proto/sandbox_options_go_proto": "Gvx.Proto/Generated/ (protoc from embedded descriptors)",
    "pkg/sentry/limits": "Gvx.Sentry/Limits/",
    "pkg/sentry/arch": "Gvx.Sentry/Arch/ (registers proto conversion pending)",
    "pkg/sentry/arch/fpu": "Gvx.Sentry/Arch/Fpu/",
    "pkg/sentry/ktime": "Gvx.Sentry/Ktime/",
    "pkg/timing": "Gvx.Sentry/Timing/",
    "runsc/starttime": "Gvx.Sentry/Starttime/",
    "pkg/seccomp": "Gvx.Sentry/Seccomp/ (SetFilterInChild not ported)",
    "pkg/seccomp/precompiledseccomp": "Gvx.Sentry/Seccomp/",
    "pkg/state/pretty": "Gvx.State/Pretty/",
    "pkg/state": "Gvx.State/State/ plus the Gvx.State.Generators source generator (both engines)",
    "pkg/refs": "Gvx.Base/Refs/Refs.cs",
    "internal/weakmap": "Gvx.Base/Weakmap/WeakMap.cs",
    "pkg/tcpip/transport/tcpconntrack": "Gvx.Tcpip/Transport/Tcpconntrack/",
    "pkg/sentry/platform/hvcommon": "Gvx.Platform/Hvcommon/",
    "pkg/sentry/platform": "Gvx.Sentry/Platform/",
    "pkg/pinring": "Gvx.Host/Pinring/",
    "runsc/specutils/seccomp": "Gvx.Runsc/Specutils/Seccomp/",
    "pkg/sentry/devices/tundev": "Gvx.Sentry/Devices/Tundev/",
    "pkg/sentry/strace": "Gvx.Sentry/Strace/",
    "pkg/sentry/socket/netfilter": "Gvx.Sentry/Socket/Netfilter/",
    "pkg/sentry/fsimpl/user": "Gvx.Sentry/Fsimpl/User/",
    "runsc/boot/filter": "Gvx.Runsc/Boot/Filter/",
    "runsc/boot/filter/config": "Gvx.Runsc/Boot/Filter/Config/",
    "pkg/sentry/fsimpl/signalfd": "Gvx.Sentry/Fsimpl/Signalfd/",
    "runsc/cmd/util": "Gvx.Runsc/Cmd/Util/",
    "runsc/cli": "Gvx.Runsc/Cli/",
    "runsc/cli/maincli": "Gvx.Runsc/Cli/",
    "runsc/cli/sentrycli": "Gvx.Runsc/Cli/",
    "cmd/rungvx": "tools/Gvx.Rungvx.Cli/ (Native AOT)",
    "runsc/cmd/profile": "Gvx.Runsc/Cmd/Profile/",
    "runsc/cmd/trace": "Gvx.Runsc/Cmd/Trace/",
    "runsc/cmd/nvproxy": "Gvx.Runsc/Cmd/Nvproxy/",
    "runsc/cmd/sentry/forwardcmd": "Gvx.Runsc/Cmd/Sentry/Forwardcmd/",
    "runsc/cmd/metricserver/metricservercmd": "Gvx.Runsc/Cmd/Metricserver/",
    "runsc/cmd/metricserver": "Gvx.Runsc/Cmd/Metricserver/, tools/Gvx.MetricServer.Cli",
    "runsc/metricserver": "Gvx.Runsc/Metricserver/ (profile endpoints answer 501)",
    "runsc/metricserver/containermetrics": "Gvx.Runsc/Metricserver/Containermetrics/",
    "runsc/cmd/alias": "Gvx.Runsc/Cmd/Alias/",
    "pkg/sentry/socket/control": "Gvx.Sentry/Socket/Control/",
    "pkg/sentry/socket/unix": "Gvx.Sentry/Socket/Unix/",
    "pkg/sentry/socket/netlink/genetlink": "Gvx.Sentry/Socket/Netlink/Genetlink/",
    "pkg/sentry/socket/netlink/rdma": "Gvx.Sentry/Socket/Netlink/Rdma/",
    "pkg/sentry/socket/netlink/netfilter": "Gvx.Sentry/Socket/Netlink/Netfilter/",
    "pkg/sentry/socket/netstack/packetmmap": "Gvx.Sentry/Socket/Netstack/Packetmmap/",
    "pkg/sentry/socket/plugin": "Gvx.Sentry/Socket/Plugin/",
    "pkg/sentry/socket/netlink": "Gvx.Sentry/Socket/Netlink/",
    "pkg/sentry/socket/netlink/route": "Gvx.Sentry/Socket/Netlink/Route/",
    "pkg/sentry/socket/netlink/uevent": "Gvx.Sentry/Socket/Netlink/Uevent/",
    "pkg/sentry/fsimpl/devpts": "Gvx.Sentry/Fsimpl/Devpts/",
    "pkg/sentry/devices/ttydev": "Gvx.Sentry/Devices/Ttydev/",
    "pkg/sentry/fdimport": "Gvx.Sentry/Fdimport/",
    "pkg/sentry/watchdog": "Gvx.Sentry/Watchdog/",
    "pkg/sentry/syscalls": "Gvx.Sentry/Syscalls/",
    "pkg/sentry/kernel/fasync": "Gvx.Sentry/Kernel/Fasync/",
    "pkg/sentry/devices/rdmaproxy": "Gvx.Sentry/Devices/Rdmaproxy/ (uverbs devices, RDMA_VERBS_IOCTL translation, page mirroring, event FDs, driver registry, seccomp rules)",
    "pkg/sentry/devices/rdmaproxy/cxproxy": "Gvx.Sentry/Devices/Rdmaproxy/Cxproxy/",
    "pkg/sentry/devices/rdmaproxy/efaproxy": "Gvx.Sentry/Devices/Rdmaproxy/Efaproxy/",
    "pkg/sentry/devices/rdmaproxy/genericproxy": "Gvx.Sentry/Devices/Rdmaproxy/Genericproxy/",
    "pkg/sentry/fsimpl/cgroupfs": "Gvx.Sentry/Fsimpl/Cgroupfs/ (Go stores the v1 memory and cpu limits without enforcing them; save and restore through the state model)",
    "runsc/profile": "Gvx.Runsc/Profile/ (no pprof data)",
    "runsc/hostsettings": "Gvx.Runsc/Hostsettings/",
    "runsc/gvisorbinaries": "Gvx.Runsc/Gvisorbinaries/",
    "runsc/console": "Gvx.Runsc/Console/",
    "runsc/cmd/sandboxsetup": "Gvx.Runsc/Cmd/Sandboxsetup/",
    "runsc/client": "Gvx.Runsc/Client/",
    "pkg/syserr": "Gvx.Base/Syserr/ plus Gvx.Tcpip/SyserrNetstack.cs",
    "pkg/sentry/control/controlapi": "Gvx.Control/Sentry/Control/Controlapi/",
    "pkg/control/server": "Gvx.Control/Control/Server.cs",
    "runsc/boot/sentryapi": "Gvx.Runsc/Boot/Sentryapi/",
    "runsc/boot/portforward": "Gvx.Runsc/Boot/Portforward/",
    "pkg/sentry/state/stateipc": "Gvx.Control/Sentry/State/Stateipc/",
    "pkg/sentry/fsimpl/devtmpfs": "Gvx.Sentry/Fsimpl/Devtmpfs/ (save and restore through the state model)",
    "pkg/sentry/fsimpl/fsconfigfd": "Gvx.Sentry/Fsimpl/Fsconfigfd/",
    "pkg/sentry/fsimpl/mountfd": "Gvx.Sentry/Fsimpl/Mountfd/",
    "pkg/sentry/fsimpl/ebpffd": "Gvx.Sentry/Fsimpl/Ebpffd/",
    "pkg/sentry/fdcollector": "Gvx.Sentry/Fdcollector/",
    "pkg/sigframe": "Gvx.Platform/Sigframe/ (layout only; stack switch not ported)",
    "pkg/sentry/fsimpl/erofs": "Gvx.Sentry/Fsimpl/Erofs/ (checkpoint pending)",
    "runsc/gofer/fs": "Gvx.Runsc/Gofer/Fs/",
    "runsc/gofer/fs/extension": "Gvx.Runsc/Gofer/Fs/Extension/",
    "runsc/gofer/fs/filter": "Gvx.Runsc/Gofer/Fs/Filter/",
    "runsc/gofer/fs/filter/config": "Gvx.Runsc/Gofer/Fs/Filter/Config.cs",
    "runsc/gofer/filter": "Gvx.Runsc/Gofer/Filter/",
    "runsc/container": "Gvx.Runsc/Container/",
    "runsc/gofer/net": "Gvx.Runsc/Gofer/Net/ (proxy and passt modes)",
    "runsc/cmd/netgofer": "tools/Gvx.Netgofer.Cli/, Gvx.Runsc/Cli/Cli.cs (Netgofercli)",
    "runsc/gofer/net/filter": "Gvx.Runsc/Gofer/Net/Filter/",
    "runsc/gofer/net/filter/config": "Gvx.Runsc/Gofer/Net/Filter/Config/",
    "pkg/gvx/control": "Gvx.Runsc/Control/ (Linux, macOS, Windows)",
    "pkg/sentry/fsimpl/overlay": "Gvx.Sentry/Fsimpl/Overlay/ (tar, save and restore through the state model, Landlock slots not ported)",
    "pkg/sentry/state/stateio": "Gvx.Sentry/State/Stateio/",
    "pkg/gvx/shm": "Gvx.Runsc/Shm/ (Linux, Darwin, Windows)",
    "pkg/sentry/platform/whpx": "Gvx.Platform/Whpx/ (real-hypervisor runs only on WHPX hosts)",
    "pkg/sentry/platform/hvf": "Gvx.Platform/Hvf/ (real-hypervisor runs only on macOS; no self-sign and re-exec)",
    "pkg/sentry/platform/platforms": "Gvx.Platform/Platforms.cs (call Platforms.Register())",
    "pkg/sentry/loader": "Gvx.Sentry/Loader/ (save/restore not ported)",
    "pkg/sentry/fsimpl/pipefs": "Gvx.Sentry/Fsimpl/Pipefs/",
    "pkg/sentry/fsimpl/mqfs": "Gvx.Sentry/Fsimpl/Mqfs/",
    "pkg/sentry/fsimpl/fuse": "Gvx.Sentry/Fsimpl/Fuse/",
    "pkg/devutil": "Gvx.Gofer/Devutil/",
    "internal/testelf": "none: fixtures come from oracle/testelfshadow",
    "pkg/hostlockdown": "Gvx.Host/Hostlockdown/ (Linux, Windows, macOS)",
    "internal/lockdownprobe": "Gvx.Host/Hostlockdown/Report.cs (report only)",
    "pkg/xdp": "Gvx.Host/Xdp/ (BPF loader is tools/xdp/cmd)",
    "pkg/rdma": "Gvx.Host/Rdma/",
    "pkg/tcpip/link/xdp": "Gvx.Tcpip/Link/Xdp/",
    "pkg/tcpip/link/qdisc/tbf": "Gvx.Tcpip/Link/Qdisc/Tbf/",
    "pkg/tcpip/link/wgtun": "Gvx.Tcpip/Link/Wgtun/",
    "pkg/sentry/platform/systrap/sysmsg": "Gvx.Platform/Systrap/Sysmsg/",
    "pkg/sentry/platform/systrap/stubfilter": "Gvx.Platform/Systrap/Stubfilter/",
    "pkg/sentry/platform/systrap/usertrap": "Gvx.Platform/Systrap/Usertrap.cs (State waits on kernel.Task)",
    "pkg/sentry/mm": "Gvx.Sentry/Mm/ (save and restore through the state model; async page loading not ported)",
    "pkg/sentry/socket/unix/transport": "Gvx.Sentry/Socket/Unix/Transport/",
    "pkg/sentry/fsimpl/tmpfs": "Gvx.Sentry/Fsimpl/Tmpfs/ (save and restore of regular files, directories, symbolic links, device files, and named pipes through the state model; tar and fscheckpoint deferred)",
    "pkg/sentry/platform/ptrace": "Gvx.Platform/Ptrace/ (linux/amd64 engine; arm64 host pieces pending)",
    "pkg/sentry/platform/ptrace/stubfilter": "Gvx.Platform/Ptrace/Stubfilter.cs",
    "pkg/safecopy": "Gvx.Memory/Safecopy/ (fault recovery not portable)",
    "pkg/sentry/hostfd": "Gvx.Sentry/Hostfd/",
    "pkg/aio": "Gvx.Host/Aio/",
    "pkg/sentry/time": "Gvx.Sentry/Time/",
    "pkg/sentry/kernel/ipc": "Gvx.Sentry/Kernel/Ipc/",
    "pkg/sentry/kernel/semaphore": "Gvx.Sentry/Kernel/Semaphore/",
    "pkg/sentry/kernel/msgqueue": "Gvx.Sentry/Kernel/Msgqueue/",
    "pkg/sentry/kernel/mq": "Gvx.Sentry/Kernel/Mq/",
    "pkg/sentry/kernel/shm": "Gvx.Sentry/Kernel/Shm/",
    "pkg/sentry/kernel/pipe": "Gvx.Sentry/Kernel/Pipe/",
    "pkg/sentry/blockdev": "Gvx.Sentry/Blockdev/",
    "pkg/sentry/fsimpl/fsutilx": "Gvx.Sentry/Fsimpl/Fsutilx/",
    "pkg/sentry/fsimpl/chunkcache": "Gvx.Sentry/Fsimpl/Chunkcache/",
    "pkg/sentry/fsimpl/eventfd": "Gvx.Sentry/Fsimpl/Eventfd/ (save and restore through the state model)",
    "pkg/sentry/fsimpl/timerfd": "Gvx.Sentry/Fsimpl/Timerfd/",
    "pkg/sentry/fsimpl/nsfs": "Gvx.Sentry/Fsimpl/Nsfs/",
    "pkg/sentry/fsimpl/sockfs": "Gvx.Sentry/Fsimpl/Sockfs/",
    "pkg/sentry/fsimpl/dev": "Gvx.Sentry/Fsimpl/Dev/",
    "pkg/sentry/inet": "Gvx.Sentry/Inet/",
    "pkg/sentry/fsutil": "Gvx.Sentry/Fsutil/",
    "pkg/sentry/vfs/memxattr": "Gvx.Sentry/Vfs/Memxattr/",
    "pkg/tcpip/adapters/gonet": "Gvx.Tcpip/Adapters/Gonet/",
    "runsc/cgroup": "Gvx.Runsc/Cgroup/ (systemd D-Bus calls not ported)",
    "runsc/specutils": "Gvx.Runsc/Specutils/ and Gvx.Runsc/Specs/ (StartInNS, SetUIDGIDMappings, MaybeRunAsRoot pending)",
    "runsc/autoplatform": "Gvx.Runsc/Autoplatform/",
    "runsc/donation": "Gvx.Runsc/Donation/",
    "pkg/sentry/platform/platformdesc": "Gvx.Sentry/Platform/Platformdesc/",
    "pkg/sentry/fsimpl/kernfs": "Gvx.Sentry/Fsimpl/Kernfs/ (save and restore of dentries, ordered children, static symlinks, generic directory FDs, and dynamic bytes FDs through the state model)",
    "pkg/tcpip/link/sharedmem/pipe": "Gvx.Tcpip/Link/Sharedmem/Pipe/",
    "pkg/tcpip/link/sharedmem/queue": "Gvx.Tcpip/Link/Sharedmem/Queue/",
    "pkg/tcpip/link/sharedmem": "Gvx.Tcpip/Link/Sharedmem/",
    "pkg/tcpip/link/fdbased": "Gvx.Tcpip/Link/Fdbased/",
    "pkg/tcpip/link/tun": "Gvx.Tcpip/Link/Tun/",
    "pkg/tcpip/link/vxlan": "Gvx.Tcpip/Link/Vxlan/",
    "pkg/bpf": "Gvx.Abi/Bpf/",
    "pkg/sentry/unimpl": "Gvx.Sentry/Unimpl/",
    "pkg/sentry/uniqueid": "Gvx.Sentry/UniqueId/",
    "pkg/sentry/socket/netlink/nlmsg": "Gvx.Sentry/Socket/Netlink/Nlmsg/",
    "pkg/sentry/state/checkpointfiles": "Gvx.Sentry/State/CheckpointFiles.cs",
    "pkg/state/wire": "Gvx.State/Wire/",
    "pkg/compressio": "Gvx.State/Compressio/ (compressed bytes differ from Go; cross-decoding proven)",
    "pkg/state/statefile": "Gvx.State/Statefile/",
    "pkg/atomicbitops": "Gvx.Base/AtomicBitops/",
    "pkg/sync": "Gvx.Base/Sync/",
    "pkg/sync/locking": "not needed: debug-only lock-order checker, no-ops in normal builds",
    "pkg/sleep": "Gvx.Base/Sleep/",
    "pkg/cpuid": "Gvx.Base/Cpuid/ (Darwin and Windows arm64 probing uses .NET intrinsics)",
    "pkg/tcpip": "Gvx.Tcpip/*.cs",
    "pkg/tcpip/header": "Gvx.Tcpip/Header/",
    "pkg/tcpip/faketime": "Gvx.Tcpip/Faketime/",
    "pkg/tcpip/ports": "Gvx.Tcpip/Ports/",
    "pkg/tcpip/transport": "Gvx.Tcpip/Transport/",
    "pkg/tcpip/internal/tcp": "Gvx.Tcpip/Internal/Tcp/",
    "pkg/secio": "Gvx.Base/Secio/Secio.cs",
    "pkg/goid": "Gvx.Interop/HostThread.cs (ManagedId)",
    "pkg/hosttid": "Gvx.Interop/HostThread.cs (Current)",
    "pkg/gohacks": "not needed: spans, MemoryMarshal, and Encoding replace the unsafe string and slice casts",
    "pkg/sentry/loader/vdsodata": "Gvx.Sentry/Loader/VdsoData.cs (images embedded from .references)",
    "pkg/sentry/hostcpu": "Gvx.Sentry/HostCpu.cs",
    "pkg/sentry/kernel/sched": "Gvx.Sentry/Kernel/Sched.cs",
    "pkg/sentry/kernel/version": "Gvx.Sentry/Kernel/Version.cs",
    "pkg/sentry/platform/interrupt": "Gvx.Sentry/Platform/Interrupt.cs",
    "pkg/oci": "Gvx.Oci/ (compile path, references, registry client, credentials, layer cache, image store, prune; archive save, load, and push pending)",
    "pkg/sentry/devices/memdev": "Gvx.Sentry/Devices/Memdev/ (with /dev/kmsg)",
    "pkg/sentry/fsimpl/iouringfs": "Gvx.Sentry/Fsimpl/Iouringfs/",
    "pkg/sentry/kernel/memevent": "Gvx.Sentry/Kernel/Memevent/",
    "pkg/sentry/fsimpl/ext4lite": "Gvx.Sentry/Fsimpl/Ext4lite/ (engine, JBD2 journal and replay, fsckLite, compaction, hole punching, fallocate modes, VFS filesystem with mapped pages, Linux, macOS, and Windows storage backends, checkpoint save and restore)",
    "pkg/tcpip/transport/tcp": "Gvx.Tcpip/Transport/Tcp/ (save and restore through Gvx.Sentry/Socket/Netstack/TcpipTcpState*.cs)",
    "pkg/tcpip/network/internal/ip": "Gvx.Tcpip/Network/Internal/Ip/ (DAD and GMP Restore included)",
}
PARTIAL = {
    "pkg/rungvx": "Gvx.Runsc/Rungvx/ (every command: run, exec, images, image group, load, save, pull, login, tag, rmi, inspect, cp, export, mount with the rpcfs server and its watcher, net-policy, port, volume, system, control commands, checkpoint, completion, license, version, flag parsing, env files, the --format template engine); remaining: push (OCI push is not ported), and running restore (gvx.Restore is not ported)",
    "pkg/sentry/fsimpl/rpcfs": "Gvx.Sentry/Fsimpl/Rpcfs/ (filesystem, file descriptions, watch reconciler, lifecycle Handle, quiesce, attach and detach, CompleteRestore); remaining: the checkpoint state model of its stateify types",
    "pkg/gvx": "Gvx.Runsc/Sdk/ (Config normalization and every parser, mount validation, CPU profiles, user resolution, command composition, ELF checks, backend selection and hints, checkpoint manifest and restore checks, layer preparation and pull policy, Sandbox New/Run/Close on Linux systrap, kernel runner and memory guard, boot VFS and image volumes, stdio and TTY, none/NAT/link networking and port forwards, hostfs mount opening, keyctl and reboot hooks, Linux host lockdown filter, the named volume store, ext4lite volumes (named, image, read-only shared, ephemeral, root, overlay lower and upper), system information, boot-time Unix forwards and guest socket port forwards, the control server and its handlers with the control-protocol Unix forwards, WHPX, HVF, and Windows systrap platform opening, the Windows lockdown bridges, Windows and macOS host RAM, Windows volume sizes and ephemeral files, the Windows and macOS terminal, the Windows volume directory junction, the macOS and Windows volume store stat, the macOS ephemeral staging file, the extension SPI and runner with helper processes on Linux, macOS, and Windows, rpcfs mounts through mount.serve with the stream rpcfs client, hostfs bind attachment by directory descriptor); remaining: checkpoint and restore (with the checkpoint control methods and the local rpcfs client of ServeMounts), the macOS Seatbelt file extensions of bind attachment, WireGuard mode",
    "pkg/sentry/socket/hostinet": "Gvx.Sentry/Socket/Hostinet/ (host sockets, their I/O and ioctls, the host inet.Stack); remaining: save/restore",
    "runsc/boot": "Gvx.Runsc/Boot/ (loader, controller, network, mounts, boot command, checkpoint and restore in LoaderSave.cs and LoaderRestore.cs); remaining: restore of filestores from filesystem checkpoints, host networking, and rootfs upper layer extraction, fscheckpoint, autosave, nvproxy and tpuproxy checkpoints, the sysfs RDMA tree, plugin networks, NAT blob, compat log",
    "pkg/sentry/fsimpl/cgroup2fs": "Gvx.Sentry/Fsimpl/Cgroup2fs/ (save and restore through the state model; memory.max enforcer and cpu.max budgets); remaining: the kernel log, reported memory, and task CPU meters of the saved root state, and pausing the enforcer before a save",
    "pkg/sentry/state": "Gvx.Control/Sentry/State/State.cs (SaveOpts.Save with pages files, save status, and BeforeResume); remaining: filesystem bundles (kernel.FSSave)",
    "pkg/sentry/control": "Gvx.Control/Sentry/Control/ (StateControl: Save, ConvertToStateSaveOpts, PostResume, PostRestore, the save/restore exec hooks); remaining: cuda-checkpoint (needs nvproxy), the TPU checkpoint hooks of tpu_control.go, split filesystem checkpoints, external networking toggles (Profile writes no profile data)",
    "runsc/cmd": "Gvx.Runsc/Cmd/; remaining: gofer process body (lisafs server and root setup), bwrap launch, Forwardcmd metric-metadata and coverage symbolization",
    "pkg/sentry/fsimpl/sys": "Gvx.Sentry/Fsimpl/Sys/ (extension topologies of ext_xplat.go; save and restore through the state model; disk, net link, host, error, kcov, and bpffs inodes not saved yet); remaining: the RDMA tree (rdma.go)",
    "pkg/sentry/devices/tpuproxy/accel": "Gvx.Sentry/Devices/Tpuproxy/Accel/ (gasket device files, buffer pinning, interrupts, mmap); remaining: checkpoint and restore of open files",
    "pkg/sentry/devices/tpuproxy/vfio": "Gvx.Sentry/Devices/Tpuproxy/Vfio/ (container, TPU group, and PCI device files, DMA pinning, mmap, device remapping types); remaining: checkpoint and restore of open files",
    "pkg/sentry/devices/nvproxy": "Gvx.Sentry/Devices/Nvproxy/ (frontend, UVM, UVM tools, and nvidia-caps devices, driver ABI tables, seccomp rules, device remapping); remaining: checkpoint and restore of driver objects, DriverABIInfo (tools only)",
    "runsc/cmd/alias/bwrap": "Gvx.Runsc/Cmd/Alias/ (parser, sandbox preparation); remaining: the launch through sandboxexec/sandbox",
    "sandboxexec/sandbox": "Gvx.Runsc/Cmd/Alias/Bwrap.cs (Mount and MountType only); remaining: the sandbox API",
    "pkg/sentry/socket": "Gvx.Sentry/Socket/; Unix sockets save and restore through the state model; remaining: netstack save/restore",
    "pkg/sentry/socket/netstack": "Gvx.Sentry/Socket/Netstack/ (the stack, TCP, UDP, raw, and packet sockets save and restore; restoredStackCreator); remaining: save/restore of packet mmap rings",
    "pkg/sentry/fsimpl/host": "Gvx.Sentry/Fsimpl/Host/ (save and restore of imported pipes and files through the state model, with host FDs remapped by restore key); remaining: save/restore of host TTYs, host file mappings, and partly read pipe buffers",
    "pkg/sentry/syscalls/linux": "Gvx.Sentry/Syscalls/Linux/; remaining: sysinfo",
    "pkg/sentry/fsimpl/proc": "Gvx.Sentry/Fsimpl/Proc/ (save and restore of the static tree, /proc/sys with its conntrack files, and task directories through the state model); remaining: cgroup contents (needs cgroup2fs), seccomp and pidfd and TTY fields (kernel stage 2), save/restore of net directories and file descriptions other than kernfs ones",
    "runsc/sandbox": "Gvx.Runsc/Sandbox/ (netgofer proxy link); remaining: XDP, RDMA netdevs, --reproduce-nat",
    "pkg/sentry/kernel": "Gvx.Sentry/Kernel/ (tasks, namespaces, signals, exit/wait, clone, exec, FD tables, timekeeper, timers, seccomp, rseq, pidfd, setns/unshare, identity, ptrace, TTY hooks, usertrap, session keyrings, CPU meters and cpu.max budgets, SaveTo and LoadFrom through the state model in Gvx.Sentry/StateModel/ with pages files and AsyncMFLoader, checkpoint generations and save status); remaining: kcov, keyrings, seccomp user-notify, vsyscall, saving and restoring restart blocks, netstack sockets, SCM_RIGHTS messages, bound Unix sockets, named pipes, and TTYs",
    "internal/gvxshim": "Gvx.Runsc/Gvxshim/ (host-independent core), Gvx.Shim/Gvxshim/ (ttRPC service; Linux and macOS lifecycle, pinning, log, stop server, main; macOS LOCAL_PEERCRED and pthread_fchdir_np bind; Windows DACL and owner checks, NtCreateFile opens, file identities, LockFileEx locks, protected named pipes behind the IShimListener seam, WaitNamedPipeW absence check, pipe log sink, CancelSynchronousIo bounded I/O; Windows os.Root pinning (WinRoot), handle-relative rename, start path with a detached CreateProcessW child, delete path; start and delete flows pinned by the gvxshimwin host golden); remaining: a first pass of that host golden on a Windows runner",
    "pkg/netbackend": "Gvx.Netbackend/ (NAT forwarder and DNS relay, port, dynamic, and control forwarders, NAT policy, specs, resolver config, dial answers, WireGuard config, packet link, bandwidth shaper); remaining: WireGuard data path (needs wireguard-go)",
    "pkg/sentry/platform/systrap": "Gvx.Platform/Systrap/ (Linux amd64 engine, Windows host engine, pure logic); remaining: arm64 engine paths, usertrap State (needs kernel.Task), Switch benchmark gate, engine runs on Windows CI",
    "pkg/sentry/fsimpl/hostfs": "Gvx.Sentry/Fsimpl/Hostfs/ (Linux: all modes, journal, lock, orphans, watcher, O_TMPFILE; macOS backend: stat, flags, readdir, renameatx_np, statfs, case probe, volume trust, kqueue watcher backend; name codec wired into every host boundary); Windows handle backend: NtCreateFile opens, file ids and OpenFileById, POSIX rename and delete, reparse points, LockFileEx meta lock, punch, statfs, allocate, file size, open-handle registry, counted directory link counts, ReadDirectoryChangesW watcher backend with handle quiescing (IWatchBackend; the inotify script runs on every host through the hostfswatch host golden); remaining: RENAME_EXCHANGE/WHITEOUT, save/restore",
    "pkg/sentry/vfs": "Gvx.Sentry/Vfs/ (save and restore through the state model, with epoll, inotify, and file locks; Landlock without the unused CheckAccessFS walk); remaining: mount promises",
    "pkg/ring0": "Gvx.Platform/Ring0/ (host side; guest entry assembly not ported)",
    "pkg/lisafs": "Gvx.Gofer/Lisafs/ (sample_message.go and stateify of refs and lists not ported)",
    "pkg/sentry/pgalloc": "Gvx.Sentry/Pgalloc/ (Linux memfd, macOS anonymous, and Windows VirtualAlloc and section backings; SaveTo and LoadFrom, with pages files written and read synchronously); remaining: asynchronous page loading after restore",
    "pkg/tcpip/stack": "Gvx.Tcpip/Stack/ (save and restore of a stack with loopback NICs and its transport endpoints through Gvx.Sentry/Socket/Netstack/TcpipState*.cs, preserved NICs and routes, resumable endpoints, ResetConfig and Restore); remaining: save/restore of virtual preserved NICs and neighbor entries",
}


# Packages the port does not cover. They stay listed but count toward no total.
OUT_OF_SCOPE = {
    "tools/androidprobe": "Android is out of scope",
    "pkg/sentry/platform/kvm": "guest entry runs the Go runtime in guest ring 0, which .NET cannot do; removed by decision",
    "pkg/sentry/platform/kvm/mmapfilter": "serves only the kvm platform",
    "pkg/sentry/platform/slimvm": "guest entry runs the Go runtime in guest ring 0, which .NET cannot do; removed by decision",
    "pkg/sentry/socket/plugin/cgo": "cgo bindings to a third-party C network stack (network_plugins build tag)",
    "pkg/sentry/socket/plugin/stack": "links only with network_plugins, which needs cgo (plugin/cgo)",
    "tools/checklocks": "Go lock-annotation checker",
    "tools/checklocks/cmd/checklocks": "Go lock-annotation checker",
    "tools/gvisorlint": "Go linter",
    "tools/gvisorlint/checkconst": "Go linter",
    "tools/gvisorlint/checklinkname": "Go linter",
    "tools/licenses": "Go build tool",
    "tools/slimlink": "Go linker tool",
    "tools/upstream": "Go repository tool",
    "tools/gostateify": "replaced by Gvx.State.Generators",
    "tools/gostateify/stateify": "replaced by Gvx.State.Generators",
    "tools/gostateify/internal/testfixture": "replaced by Gvx.State.Generators",
}
# Guest programs: inputs to the whole-system harness, not code to port.
OUT_OF_SCOPE_PREFIXES = {"internal/acceptprog": "guest test program, run inside sandboxes"}


def out_of_scope(rel):
    if rel in OUT_OF_SCOPE:
        return OUT_OF_SCOPE[rel]
    for pre, why in OUT_OF_SCOPE_PREFIXES.items():
        if rel == pre or rel.startswith(pre + "/"):
            return why
    return None


def main():
    env = dict(os.environ, GOOS="linux", GOARCH="amd64")
    out = subprocess.run(["go", "list", "-f", "{{.ImportPath}}|{{join .Imports \" \"}}", "./..."],
                         cwd=REF, env=env, capture_output=True, text=True, check=True).stdout
    deps = {}
    for line in out.splitlines():
        p, imps = line.split("|")
        deps[p] = [i for i in imps.split() if i.startswith(P)]
    lvl = {}

    def level(p, stack=()):
        if p in lvl:
            return lvl[p]
        if p in stack:
            return 0
        ds = [d for d in deps.get(p, []) if d in deps]
        lvl[p] = 0 if not ds else 1 + max(level(d, stack + (p,)) for d in ds)
        return lvl[p]

    for p in deps:
        level(p)

    def lines(rel):
        d = os.path.join(REF, rel)
        return sum(sum(1 for _ in open(os.path.join(d, f)))
                   for f in os.listdir(d) if f.endswith(".go") and not f.endswith("_test.go"))

    by_level = {}
    for p in deps:
        by_level.setdefault(lvl[p], []).append(p[len(P):])
    total = done = 0
    body = []
    skipped = []
    for L in sorted(by_level):
        body.append(f"\n### Level {L}\n")
        for rel in sorted(by_level[L]):
            n = lines(rel)
            if (why := out_of_scope(rel)) is not None:
                skipped.append(f"- `{rel}` ({n} lines): {why}")
                continue
            total += n
            if rel in PORTED:
                done += n
                body.append(f"- [x] `{rel}` ({n} lines): `{PORTED[rel]}`")
            elif rel in PARTIAL:
                body.append(f"- [ ] `{rel}` ({n} lines): partial, `{PARTIAL[rel]}`")
            else:
                body.append(f"- [ ] `{rel}` ({n} lines)")
    inscope = len(deps) - len(skipped)
    print(f"Ported: {len(PORTED)} of {inscope} packages, {done} of {total} non-test Go lines ({100 * done / total:.2f}%).")
    print("\n".join(body))
    print("\n### Out of scope\n")
    print("\n".join(skipped))


if __name__ == "__main__":
    main()
