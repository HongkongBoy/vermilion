#!/bin/sh
# ZAP daemon + MCP addon. The MCP addon only binds 127.0.0.1:8282 inside the container,
# so a tiny python3 TCP relay listens on 0.0.0.0:18282 and forwards to it; Docker publishes
# host 127.0.0.1:8282 -> container 18282.
python3 - <<'PY' &
import socket, threading

TARGET = ("127.0.0.1", 8282)

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except Exception:
            pass

def handle(c):
    try:
        u = socket.create_connection(TARGET, timeout=5)
    except Exception:
        c.close()
        return
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    pipe(u, c)
    c.close()

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18282))
s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY

exec /zap/zap.sh -daemon -host 0.0.0.0 -port 8090 -silent -loglevel WARN -configfile "${ZAP_MCP_CONFIG:-/zap/mcp.properties}"
