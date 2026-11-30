"""UDP flood tools for S5, beside S2's traffic.py (whose sink keeps every packet, too much for a flood).
Each runs inside one namespace and writes JSON on SIGTERM.

  sink BIND PORT OUT.json            count datagrams per 10 ms bin; record every arrival gap over 50 ms,
                                     including the one from the last arrival to the stop; between SIGUSR1
                                     and SIGUSR2, also the exact time of every arrival ("arrivals")
  send DST PORT RATE SIZE OUT.json   sequenced datagrams of SIZE bytes; RATE 0 = as fast as possible
"""
import json
import signal
import socket
import struct
import sys
import time

stop = []
recording = []
signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
signal.signal(signal.SIGINT, lambda *a: stop.append(1))
signal.signal(signal.SIGUSR1, lambda *a: recording.append(1))
signal.signal(signal.SIGUSR2, lambda *a: recording.clear())


def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def sink(bind, port, out):
    s = socket.socket(fam(bind), socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    s.bind((bind, int(port)))
    s.settimeout(0.05)
    bins = {}
    gaps = []
    total = 0
    nbytes = 0
    max_seq = -1
    first = last = None
    arrivals = []
    ready = time.time()
    print("ready", flush=True)
    while not stop:
        try:
            d = s.recv(65536)
        except (socket.timeout, InterruptedError):
            continue
        now = time.time()
        if recording:
            arrivals.append(now)
        if last is not None and now - last > 0.05:
            gaps.append((round(last, 4), round(now - last, 4)))
        if first is None:
            first = now
        last = now
        total += 1
        nbytes += len(d)
        b = int(now * 100)
        bins[b] = bins.get(b, 0) + 1
        if len(d) >= 4:
            max_seq = max(max_seq, struct.unpack_from("!I", d)[0])
    stopped = time.time()
    # A flow that stopped for good leaves no arrival to close its gap; the stop closes it.
    since = ready if last is None else last
    if stopped - since > 0.05:
        gaps.append((round(since, 4), round(stopped - since, 4)))
    json.dump({"total": total, "bytes": nbytes, "first": first, "last": last, "max_seq": max_seq,
               "gaps": gaps, "bins": bins, "stopped": stopped, "arrivals": arrivals}, open(out, "w"))


def send(dst, port, rate, size, out):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM)
    rate = float(rate)
    pad = b"x" * max(0, int(size) - 12)
    addr = (dst, int(port))
    t0 = time.time()
    seq = 0
    errors = 0
    print("ready", flush=True)
    while not stop:
        if rate > 0:
            due = t0 + seq / rate
            now = time.time()
            if due > now:
                time.sleep(min(due - now, 0.05))
                continue
        try:
            s.sendto(struct.pack("!Id", seq, 0.0) + pad, addr)
        except OSError:
            errors += 1
        seq += 1
    t1 = time.time()
    json.dump({"t0": t0, "t1": t1, "rate": rate, "sent": seq, "errors": errors}, open(out, "w"))


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])
