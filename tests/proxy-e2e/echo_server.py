# A host test server of scripts/proxy-e2e.sh, the C#-only harness of the
# HTTP egress proxy (docs/port/http-proxy.md), for the runsc case, which
# needs the server inside the sandbox's network namespace. It answers each
# request with its own head as the body, over HTTP on PORT and over HTTPS on
# TLSPORT, and prints "ready" once both listen.
#
# Usage: python3 echo_server.py ADDR PORT TLSPORT CERT KEY
import socket
import ssl
import sys
import threading

addr, port, tlsport, cert, key = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]


def serve(conn):
    try:
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, buf = buf.split(b"\r\n\r\n", 1)
            head += b"\r\n\r\n"
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            while len(buf) < length:
                buf += conn.recv(4096)
            buf = buf[length:]
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(head) + head)
    except OSError:
        pass
    finally:
        conn.close()


def listen(p, ctx):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, p))
    s.listen(64)

    def loop():
        while True:
            c, _ = s.accept()
            if ctx is not None:
                try:
                    c = ctx.wrap_socket(c, server_side=True)
                except (OSError, ssl.SSLError):
                    c.close()
                    continue
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
listen(port, None)
listen(tlsport, ctx)
print("ready", flush=True)
sys.stdin.read()
