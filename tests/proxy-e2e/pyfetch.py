# A guest client of scripts/proxy-e2e.sh, the C#-only harness of the HTTP
# egress proxy (docs/port/http-proxy.md). It fetches with the requests
# package (or pip's vendored copy when requests is not installed), then with
# urllib from the standard library.
import sys
import urllib.request

try:
    import requests
    name = "requests"
except ImportError:
    from pip._vendor import requests
    name = "pip-requests"
r = requests.get(sys.argv[1])
print("%s status %d" % (name, r.status_code))
sys.stdout.write(r.text)
with urllib.request.urlopen(sys.argv[1] + "-urllib") as u:
    print("urllib status %d" % u.status)
    sys.stdout.write(u.read().decode())
