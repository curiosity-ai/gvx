# A guest client of scripts/proxy-e2e.sh, the C#-only harness of the HTTP
# egress proxy (docs/port/http-proxy.md): a WebSocket upgrade through the
# proxy, then one masked frame that the upstream echoes.
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=20)
s.sendall(("GET /ws HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" % (host, port)).encode())
head = b""
while b"\r\n\r\n" not in head:
    c = s.recv(1)
    if not c:
        break
    head += c
print("ws " + head.split(b"\r\n")[0].decode())
frame = bytes([0x81, 0x85, 1, 2, 3, 4]) + bytes(b ^ m for b, m in zip(b"hello", [1, 2, 3, 4, 1]))
s.sendall(frame)
got = b""
while len(got) < len(frame):
    c = s.recv(64)
    if not c:
        break
    got += c
print("ws echo ok" if got == frame else "ws echo mismatch")
