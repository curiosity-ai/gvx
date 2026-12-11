#!/usr/bin/env bash
# A full-system emulated linux/arm64 VM (qemu TCG) for running the port's
# arm64 code on a real arm64 kernel. See docs/port/arm64-vm.md.
#
# Usage:
#   scripts/arm64-vm.sh setup            download the Ubuntu 24.04 arm64 cloud image, make the disk, key, and seed
#   scripts/arm64-vm.sh start            boot the VM in the background and wait for ssh
#   scripts/arm64-vm.sh provision        install the guest packages, the .NET runtime, Go, and the host's proxy CA
#   scripts/arm64-vm.sh kit              build the tree for linux/arm64 on the host and copy it into the guest
#   scripts/arm64-vm.sh tests ARGS...    run the test binary in the guest (xUnit runner arguments, such as -class)
#   scripts/arm64-vm.sh e2e [CASE,...]   record the sandbox cases with the Go runsc in the guest, then
#                                        run the C# runsc on them (SandboxE2ETests)
#   scripts/arm64-vm.sh containers [CASE...]  run container harness cases in arm64 images under
#                                        the Go and the C# runsc, the Go run as the reference
#   scripts/arm64-vm.sh ssh [ARGS...]    open a root shell (or run ARGS) in the guest
#   scripts/arm64-vm.sh run CMD...       run a shell command in the guest
#   scripts/arm64-vm.sh push SRC DST     copy a host file or directory to a guest path (rsync)
#   scripts/arm64-vm.sh pull SRC DST     copy a guest path to the host (rsync)
#   scripts/arm64-vm.sh stop             power the guest off
#   scripts/arm64-vm.sh status           print whether the VM runs
#
# Environment: A64_VM_DIR (default /tmp/a64-vm) holds the image, the disk,
# the key, the console log, and the host side of the kit; A64_VM_PORT
# (default 2264) is the host port forwarded to the guest's ssh; A64_VM_CPUS
# (default 3) and A64_VM_MEM (default 4G) size the guest; A64_VM_DISK
# (default 30G) is the virtual size of the copy-on-write disk, which grows
# only as the guest writes. A64_VM_SRC (default /tmp/a64-src) is the copy of
# the tree that `kit` builds; the guest keeps it at the same path, because
# the tests find their golden data through compile-time source paths. The
# guest kit is /opt/a64-kit.
#
# The host needs qemu-system-arm, qemu-efi-aarch64, qemu-utils,
# cloud-image-utils, clang, lld, gcc-aarch64-linux-gnu, and
# libc6-dev-arm64-cross. Without /dev/kvm the guest runs under TCG, so it is
# 10 to 50 times slower than the host and its timings mean nothing.
set -euo pipefail
dir="${A64_VM_DIR:-/tmp/a64-vm}"
port="${A64_VM_PORT:-2264}"
cpus="${A64_VM_CPUS:-3}"
mem="${A64_VM_MEM:-4G}"
disksize="${A64_VM_DISK:-30G}"
src="${A64_VM_SRC:-/tmp/a64-src}"
image_url="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img"
dotnet_channel="${A64_VM_DOTNET_CHANNEL:-11.0}"
root="$(cd "$(dirname "$0")/.." && pwd)"
dotnet="${DOTNET:-/root/.dotnet/dotnet}"

sshopts=(-i "$dir/id_ed25519" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=30)

guest() {
  ssh "${sshopts[@]}" root@127.0.0.1 "$@"
}

to_guest() {
  rsync -a --delete -e "ssh ${sshopts[*]}" "$1" "root@127.0.0.1:$2"
}

setup() {
  mkdir -p "$dir"
  if [ ! -f "$dir/noble-arm64.img" ]; then
    curl -fsSL -o "$dir/noble-arm64.img.part" "$image_url"
    mv "$dir/noble-arm64.img.part" "$dir/noble-arm64.img"
  fi
  [ -f "$dir/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C a64-vm -f "$dir/id_ed25519"
  if [ ! -f "$dir/disk.qcow2" ]; then
    qemu-img create -q -f qcow2 -F qcow2 -b "$dir/noble-arm64.img" "$dir/disk.qcow2" "$disksize"
  fi
  cat > "$dir/user-data" <<EOF
#cloud-config
hostname: a64
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$dir/id_ed25519.pub")
package_update: false
package_upgrade: false
runcmd:
  - [systemctl, disable, --now, unattended-upgrades.service, snapd.service, snapd.socket, apt-daily.timer, apt-daily-upgrade.timer, man-db.timer, fwupd-refresh.timer]
EOF
  cloud-localds "$dir/seed.img" "$dir/user-data"
  # The EFI code and variable store are 64 MiB pflash images.
  if [ ! -f "$dir/efivars.fd" ]; then
    truncate -s 64M "$dir/efivars.fd"
  fi
  if [ ! -f "$dir/efi-code.fd" ]; then
    cp /usr/share/qemu-efi-aarch64/QEMU_EFI.fd "$dir/efi-code.fd"
    truncate -s 64M "$dir/efi-code.fd"
  fi
}

running() {
  [ -f "$dir/qemu.pid" ] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null
}

start() {
  if running; then
    echo "arm64-vm: already running (pid $(cat "$dir/qemu.pid"))"
    return
  fi
  [ -f "$dir/disk.qcow2" ] || setup
  # pauth-impdef makes pointer authentication cheap under TCG; -cpu max keeps
  # SVE, so signal frames carry the SVE record as on real hardware.
  qemu-system-aarch64 \
    -machine virt -cpu max,pauth-impdef=on -smp "$cpus" -m "$mem" \
    -accel tcg,thread=multi,tb-size=512 \
    -drive if=pflash,format=raw,readonly=on,file="$dir/efi-code.fd" \
    -drive if=pflash,format=raw,file="$dir/efivars.fd" \
    -drive if=virtio,format=qcow2,file="$dir/disk.qcow2",cache=writeback \
    -drive if=virtio,format=raw,file="$dir/seed.img" \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
    -device virtio-net-pci,netdev=n0 \
    -device virtio-rng-pci \
    -display none -serial file:"$dir/console.log" \
    -daemonize -pidfile "$dir/qemu.pid"
  echo "arm64-vm: booting (console: $dir/console.log)"
  for _ in $(seq 180); do
    if guest true 2>/dev/null; then
      echo "arm64-vm: ssh is up on port $port"
      return
    fi
    sleep 5
  done
  echo "arm64-vm: ssh did not come up; see $dir/console.log" >&2
  exit 1
}

provision() {
  # gcc for the host-rootfs cases, util-linux for unshare and nsenter, rsync
  # for push and pull, strace for debugging.
  guest 'set -e
    export DEBIAN_FRONTEND=noninteractive
    cloud-init status --wait >/dev/null || true
    apt-get update -q
    apt-get install -y -q gcc libc6-dev python3 rsync util-linux iproute2 coreutils strace'
  # The guest's HTTPS goes through the host's TLS proxy when the host has
  # one, so the guest trusts the proxy's CA.
  if [ -f /root/.ccr/ca-bundle.crt ]; then
    to_guest /root/.ccr/ca-bundle.crt /usr/local/share/ca-certificates/a64-host-proxy.crt
    guest 'update-ca-certificates >/dev/null'
  fi
  # The .NET runtime of the host's version, for arm64.
  local ver
  ver="$("$dotnet" --list-runtimes | sed -n 's/^Microsoft.NETCore.App \([^ ]*\) .*/\1/p' | tail -1)"
  if [ ! -x "$dir/dotnet-arm64/dotnet" ]; then
    curl -fsSL -o "$dir/dotnet-install.sh" https://dot.net/v1/dotnet-install.sh
    bash "$dir/dotnet-install.sh" --version "${ver:-latest}" --channel "$dotnet_channel" --runtime dotnet \
      --architecture arm64 --os linux --install-dir "$dir/dotnet-arm64"
  fi
  to_guest "$dir/dotnet-arm64/" /root/.dotnet/
  guest 'set -e
    mkdir -p /etc/dotnet && echo /root/.dotnet > /etc/dotnet/install_location
    ln -sf /root/.dotnet/dotnet /usr/local/bin/dotnet
    dotnet --list-runtimes'
  # Go of the host's version, for oracle/hostgolden steps that rebuild
  # package copies.
  local gover
  gover="$(go env GOVERSION)"
  guest "set -e
    if [ \"\$(/usr/local/go/bin/go env GOVERSION 2>/dev/null)\" != $gover ]; then
      curl -fsSL -o /tmp/go.tgz https://go.dev/dl/$gover.linux-arm64.tar.gz
      rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
      ln -sf /usr/local/go/bin/go /usr/local/bin/go
    fi
    go version"
}

# kit builds the tree for linux/arm64 on the host. The test binary is IL with
# arm64 app hosts; the runsc tools are Native AOT, cross-compiled with clang
# and the aarch64 GNU toolchain; the oracle cross-builds the Go runsc, its
# sidecars, the probes, the sandbox case recorder, and hostgolden.
kit() {
  local k="$dir/kit" pub="$dir/publish"
  mkdir -p "$src" "$k"
  rsync -a --delete --exclude='/.git' --exclude='/.github' --exclude='bin/' --exclude='obj/' "$root/" "$src/"
  "$dotnet" build "$src/gvx.slnx" -p:AppHostRuntimeIdentifier=linux-arm64 -v quiet -nologo
  rm -rf "$pub"
  for t in Gvx.Runsc.Cli Gvx.Sentry.Cli Gvx.Netgofer.Cli Gvx.CheckpointGofer.Cli; do
    "$dotnet" publish "$src/tools/$t" -c Release -r linux-arm64 -o "$pub/$t" -v quiet -nologo
  done
  (cd "$src/oracle" && GVX_E2E_GOARCH=arm64 GVX_E2E_CC=aarch64-linux-gnu-gcc go run . sandboxe2e-kit "$k/kit")
  (cd "$src/oracle" && GVX_E2E_GOARCH=arm64 go run . sandboxe2e-recorder "$k/record-arm64")
  (cd "$src/oracle" && CGO_ENABLED=0 GOARCH=arm64 go build -o "$k/hostgolden-arm64" ./hostgolden)
  rm -rf "$k/kit/cs"
  mkdir -p "$k/kit/cs/gvisor-bin"
  cp "$pub/Gvx.Runsc.Cli/runsc" "$pub/Gvx.Sentry.Cli/gvisor_sentry" "$k/kit/cs/"
  cp "$pub/Gvx.Runsc.Cli/runsc" "$pub/Gvx.Sentry.Cli/gvisor_sentry" "$pub/Gvx.Netgofer.Cli/runsc-netgofer" \
    "$pub/Gvx.CheckpointGofer.Cli/checkpointgofer" "$k/kit/sidecars/"* "$k/kit/cs/gvisor-bin/"
  chmod -R o+rX "$k"
  to_guest "$src/" "$src/"
  to_guest "$k/" /opt/a64-kit/
  guest chmod 755 /opt/a64-kit
}

# tests runs the test binary as root in the guest.
tests() {
  guest "cd $src/tests/Gvx.Tests/bin/Debug/net11.0 && ./Gvx.Tests -noColor $*"
}

# e2e records the Go results in the guest, then runs SandboxE2ETests on them.
# runsc gofer pivots the root of its mount namespace, so both start in a
# private mount namespace, as scripts/sandbox-e2e.sh does on the host.
e2e() {
  local only="${1:-}"
  guest "set -e
    cd $src/oracle
    rm -rf /opt/a64-go-golden
    unshare -m --propagation private /opt/a64-kit/record-arm64 /opt/a64-kit/kit /opt/a64-go-golden $only || true
    cd $src/tests/Gvx.Tests/bin/Debug/net11.0
    GVX_SANDBOX_E2E=/opt/a64-kit/kit GVX_SANDBOX_E2E_GOLDEN=/opt/a64-go-golden GVX_SANDBOX_E2E_CASES=$only \
      unshare -m --propagation private ./Gvx.Tests -noColor -trait Category=Sandbox"
}

# containers unpacks the arm64 images of tests/containers/images-arm64.txt
# in the guest and runs container harness cases (default: the busybox and
# alpine ones) under the Go and the C# runsc; the Go run of each case is the
# reference of the C# run (CT_REFERENCE=go); BENCH_STEPS=1 keeps the
# checkpoint case.
containers() {
  local cases="${*:-busybox busybox-lisafs alpine stress stress-overlay-none stress-overlay-none-lisafs cgroup-ckp}"
  guest "set -e
    cd $src/oracle
    GVX_CONTAINER_ARCH=arm64 /opt/a64-kit/record-arm64 container-images /var/tmp/a64-images busybox alpine
    GVX_CONTAINER_ARCH=arm64 CT_REFERENCE=go BENCH_STEPS=1 unshare -m --propagation private \
      /opt/a64-kit/record-arm64 containere2e-run /opt/a64-kit/kit /var/tmp/a64-images go,cs $cases"
}

case "${1:-}" in
  setup) setup ;;
  start) start ;;
  provision) provision ;;
  kit) kit ;;
  tests) shift; tests "$@" ;;
  e2e) shift; e2e "$@" ;;
  containers) shift; containers "$@" ;;
  ssh) shift; exec ssh "${sshopts[@]}" -t root@127.0.0.1 "$@" ;;
  run) shift; guest "$*" ;;
  push) to_guest "$2" "$3" ;;
  pull) exec rsync -a -e "ssh ${sshopts[*]}" "root@127.0.0.1:$2" "$3" ;;
  stop)
    if running; then
      guest poweroff 2>/dev/null || true
      for _ in $(seq 60); do running || break; sleep 2; done
      running && kill "$(cat "$dir/qemu.pid")"
    fi
    rm -f "$dir/qemu.pid"
    ;;
  status) if running; then echo "running (pid $(cat "$dir/qemu.pid"), ssh port $port)"; else echo stopped; fi ;;
  *) sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
