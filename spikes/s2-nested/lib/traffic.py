"""Traffic for spike S2 (no iperf3 on this machine): a sequenced UDP blaster and sink, and a bidirectional TCP
bulk pair. Each tool runs inside one host namespace and writes JSON on exit.

  udpsink BIND PORT OUT.json              record (seq, arrival time) until SIGTERM
  udpsend DST PORT RATE SIZE OUT.json     send seq-numbered datagrams at RATE/s until SIGTERM
  tcpsink BIND PORT OUT.json              accept; read and write at full speed; byte count per 10 ms
  tcpbulk DST PORT OUT.json               connect; write and read at full speed; byte count per 10 ms
"""
import json
import select
import signal
import socket
import struct
import sys
import time

stop = []
signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
signal.signal(signal.SIGINT, lambda *a: stop.append(1))


def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def udpsink(bind, port, out):
    s = socket.socket(fam(bind), socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    s.bind((bind, int(port)))
    s.settimeout(0.1)
    rec = []
    print("ready", flush=True)
    while not stop:
        try:
            d = s.recv(65536)
        except (socket.timeout, InterruptedError):
            continue
        if len(d) >= 12:
            seq, ts = struct.unpack_from("!Id", d)
            rec.append((seq, ts, time.time()))
    json.dump({"rx": rec}, open(out, "w"))


def udpsend(dst, port, rate, size, out):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM)
    rate = float(rate)
    size = int(size)
    pad = b"x" * max(0, size - 12)
    t0 = time.time()
    seq = 0
    errors = 0
    print("ready", flush=True)
    while not stop:
        due = t0 + seq / rate
        now = time.time()
        if due > now:
            time.sleep(min(due - now, 0.05))
            continue
        try:
            s.sendto(struct.pack("!Id", seq, now) + pad, (dst, int(port)))
        except OSError:
            errors += 1
        seq += 1
    json.dump({"t0": t0, "rate": rate, "sent": seq, "errors": errors}, open(out, "w"))


def _bulk(c, out):
    c.setblocking(False)
    buf = b"y" * 65536
    rx = {}
    tx = {}
    while not stop:
        r, w, _ = select.select([c], [c], [], 0.05)
        b = int(time.time() * 100)
        if r:
            try:
                n = len(c.recv(1 << 20))
                if n == 0:
                    break
                rx[b] = rx.get(b, 0) + n
            except BlockingIOError:
                pass
            except OSError:
                break
        if w:
            try:
                n = c.send(buf)
                tx[b] = tx.get(b, 0) + n
            except BlockingIOError:
                pass
            except OSError:
                break
    json.dump({"rx": rx, "tx": tx}, open(out, "w"))


def tcpsink(bind, port, out):
    s = socket.socket(fam(bind), socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, int(port)))
    s.listen(1)
    print("ready", flush=True)
    s.settimeout(0.2)
    while not stop:
        try:
            c, _ = s.accept()
        except (socket.timeout, InterruptedError):
            continue
        _bulk(c, out)
        return


def tcpbulk(dst, port, out):
    c = socket.create_connection((dst, int(port)), timeout=5)
    print("ready", flush=True)
    _bulk(c, out)


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])
