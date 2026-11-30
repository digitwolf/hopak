"""Cuts each pcap under results/ to its first 5000 packets, so the evidence stays small (the analyses in
summary.json were made from the full captures).  python3 trim_pcaps.py"""
import glob, os, struct
HERE = os.path.dirname(os.path.abspath(__file__))
for path in glob.glob(f"{HERE}/results/**/*.pcap", recursive=True):
    with open(path, "rb") as f:
        hdr = f.read(24)
        out = [hdr]
        n = 0
        while n < 5000:
            h = f.read(16)
            if len(h) < 16:
                break
            incl = struct.unpack("=IIII", h)[2]
            out.append(h + f.read(incl))
            n += 1
    with open(path, "wb") as f:
        f.write(b"".join(out))
    print(path, n, "packets kept")
