#!/usr/bin/env bash
# Harness of the C#-only HTTP egress proxy (docs/port/http-proxy.md). The Go
# oracle has no proxy, so the tests check documented behavior: guests in the
# pinned images of the container suite (curl, wget, apt, Python requests and
# urllib, Node https and fetch, Go net/http, Java HttpClient) reach a host
# test server that echoes the request heads it receives, through allow,
# deny, path, header-match, and header-injection rules over HTTP and HTTPS,
# and through a WebSocket upgrade.
#
# Usage (as root on a Linux amd64 host):
#   scripts/proxy-e2e.sh [test] [KIT]   build the kit, then run the ProxyE2E tests
#   scripts/proxy-e2e.sh kit [KIT]      only build the kit
#
# KIT defaults to /tmp/px-proxy-e2e. The images come from GVX_CONTAINER_IMAGES
# (default /var/tmp/gvx-images; scripts/container-e2e.sh images fetches them).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mode=test
case "${1:-}" in
  test|kit) mode="$1"; shift ;;
esac
kit="$(realpath -m "${1:-/tmp/px-proxy-e2e}")"
images="$(realpath -m "${GVX_CONTAINER_IMAGES:-/var/tmp/gvx-images}")"
export PATH="/root/.dotnet:$PATH"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"

if [ "$(id -u)" != 0 ]; then
  echo "proxy-e2e: booting a sandbox needs root" >&2
  exit 1
fi

# A sandbox must never boot in the session's own mount namespace: re-exec in
# a fresh private one. Each rungvx also runs under its own unshare.
if [ "${GVX_PROXY_E2E_MNTNS:-}" != "$(readlink /proc/self/ns/mnt)" ]; then
  if [ -n "${GVX_PROXY_E2E_UNSHARING:-}" ]; then
    echo "proxy-e2e: could not enter a private mount namespace" >&2
    exit 1
  fi
  export GVX_PROXY_E2E_UNSHARING=1
  exec unshare -m --propagation private -- /bin/sh -c 'GVX_PROXY_E2E_MNTNS="$(readlink /proc/self/ns/mnt)" exec "$0" "$@"' "$0" ${mode} "$kit"
fi

case "$(uname -m)" in
  x86_64) rid=linux-x64 ;;
  *) echo "proxy-e2e: the pinned images are linux/amd64" >&2; exit 1 ;;
esac

build_kit() {
  mkdir -p "$kit/cs" "$kit/px" "$kit/images" "$kit/home" "$kit/run"
  local pub
  pub="$(mktemp -d /tmp/px-proxy-e2e-publish.XXXXXX)"
  "$dotnet" publish "$root/tools/Gvx.Rungvx.Cli" -c Release -r "$rid" -o "$pub" -v quiet -nologo
  cp "$pub/rungvx" "$kit/cs/"
  rm -rf "$pub"
  cp "$root"/tests/proxy-e2e/*.py "$root"/tests/proxy-e2e/*.js "$root"/tests/proxy-e2e/*.java "$kit/px/"
  (cd "$root/tests/proxy-e2e" && CGO_ENABLED=0 GOFLAGS= GO111MODULE=off go build -o "$kit/px/gofetch" gofetch.go)
  # Pure-Python requests and its dependencies, for images without them.
  local site
  site="$(python3 -c 'import os, requests; print(os.path.dirname(os.path.dirname(requests.__file__)))')"
  rm -rf "$kit/pylib" && mkdir -p "$kit/pylib"
  for p in requests urllib3 idna certifi charset_normalizer; do
    cp -r "$site/$p" "$kit/pylib/"
  done
  find "$kit/pylib" -name '*.so' -delete
  find "$kit/pylib" -name __pycache__ -prune -exec rm -rf {} +
  # One OCI layout archive per pinned image, from the blob store.
  python3 - "$root/tests/containers/images.txt" "$images" "$kit/images" <<'PY'
import json, os, sys, tarfile
spec, images, out = sys.argv[1:4]
for line in open(spec):
    f = line.split()
    if not f or f[0].startswith("#"):
        continue
    name, manifest = f[0], f[5]
    dst = os.path.join(out, name + ".tar")
    if os.path.exists(dst):
        continue
    blobs = os.path.join(images, "blobs", "sha256")
    mpath = os.path.join(blobs, manifest.split(":")[1])
    if not os.path.exists(mpath):
        print("proxy-e2e: image %s is not in %s; run scripts/container-e2e.sh images" % (name, images), file=sys.stderr)
        continue
    m = json.load(open(mpath))
    digests = [manifest, m["config"]["digest"]] + [l["digest"] for l in m["layers"]]
    index = {"schemaVersion": 2, "manifests": [{
        "mediaType": m.get("mediaType", "application/vnd.oci.image.manifest.v1+json"),
        "digest": manifest, "size": os.path.getsize(mpath),
        "annotations": {"org.opencontainers.image.ref.name": "px-" + name + ":latest"}}]}
    tmp = dst + ".tmp"
    with tarfile.open(tmp, "w") as t:
        for n, data in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", json.dumps(index).encode())):
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            import io
            t.addfile(ti, io.BytesIO(data))
        for d in digests:
            t.add(os.path.join(blobs, d.split(":")[1]), arcname="blobs/sha256/" + d.split(":")[1])
    os.rename(tmp, dst)
PY
}

build_kit
# The runsc case needs the sandbox-e2e kit (the C# runsc, its sidecars, and
# sandboxprobe). GVX_PROXY_E2E_RUNSC=0 skips it.
if [ "${GVX_PROXY_E2E_RUNSC:-1}" != 0 ] && [ ! -x "$kit/sandbox/cs/runsc" ]; then
  GVX_SANDBOX_E2E_MNTNS= GVX_SANDBOX_E2E_UNSHARING= "$root/scripts/sandbox-e2e.sh" kit "$kit/sandbox"
fi
[ "$mode" = kit ] && exit 0

GVX_PROXY_E2E="$kit" "$dotnet" test --project "$root/tests/Gvx.Tests" -- --filter-class "Gvx.Tests.ProxyE2ETests"
