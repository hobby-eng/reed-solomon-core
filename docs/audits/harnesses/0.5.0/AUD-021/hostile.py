"""Own reader of version 1 files, written from docs/TECHNICAL.md, against the crate's reading.
Every header byte in every value with a right checksum, field limits, every cut, every pair of
ends. usage: hostile.py PROGRAM [ARGUMENT...], the program `say` or `node say.mjs MODULE`"""
import struct, subprocess, sys, itertools, random, hashlib
T = []
for n in range(256):
    c = n
    for _ in range(8): c = c >> 1 ^ (0x82F63B78 if c & 1 else 0)
    T.append(c)
def crc(b):
    c = 0xFFFFFFFF
    for x in b: c = c >> 8 ^ T[(c ^ x) & 255]
    return (c ^ 0xFFFFFFFF).to_bytes(4, "big")
assert crc(b"123456789").hex() == "e3069283"
def seal(b): return b + crc(b)
def head(field=1, flags=0, ident=b"ab", k=2, index=0, n=20, block=4, digest=b"", ver=1, magic=b"SHRD", idl=None):
    return seal(magic + bytes([ver, field, flags, len(ident) if idl is None else idl]) + ident
                + struct.pack(">IIQI", k, index, n, block) + digest)
def trail(h): return seal(b"SHRT" + struct.pack(">I", h))
def ceil(a, b): return (a + b - 1) // b
class H: pass
def parse(b):
    """(kind, H) at the start of b."""
    if b[:4] != b"SHRD": return "absent", None
    if len(b) < 5: return "damaged", None
    if b[4] != 1: return "version", b[4]
    if len(b) < 8: return "damaged", None
    fld, flags, idl = b[5], b[6], b[7]
    if idl < 1 or idl > 32: return "damaged", None
    size = 32 + idl + 32 * (flags & 1)
    if len(b) < size or crc(b[:size - 4]) != b[size - 4:size]: return "damaged", None
    h = H(); h.raw = b[:size]; h.size = size
    if fld not in (1, 2) or flags > 1: return "unsupported", h
    h.w = fld; order = 256 ** fld
    h.k, h.index, h.n, h.block = struct.unpack(">IIQI", b[8 + idl:28 + idl])
    if not 1 <= h.k <= order or h.index >= order or h.block == 0 or h.block % h.w: return "damaged", None
    h.S = ceil(ceil(h.n, h.k), h.w) * h.w
    h.B = ceil(h.S, h.block)
    h.len = 2 * size + h.S + 4 * h.B + 12
    if h.B > 2 ** 32 or h.len >= 2 ** 64 or flags & 1 and h.n >= 2 ** 61: return "damaged", None
    h.facts = b[:12 + idl] + b[16 + idl:size - 4]
    return "sound", h
def end(b):
    if len(b) < 12 or b[-12:-8] != b"SHRT": return "absent", None
    t = b[-12:]; size = int.from_bytes(t[4:8], "big")
    if crc(t[:8]) != t[8:] or not 33 <= size <= 96 or size + 12 > len(b): return "damaged", None
    kind, h = parse(b[len(b) - 12 - size:-12])
    if kind == "sound" and (h.size != size or h.len != len(b)): return "damaged", None
    if kind == "unsupported" and h.size != size: return "damaged", None
    if kind == "absent": return "damaged", None
    return kind, h
def read(b):
    (a, x), (z, y) = parse(b), end(b)
    if a == "sound" and z == "sound" and x.raw != y.raw: return "Conflict", None
    if a == "unsupported" and z == "sound": return "Conflict", None
    if a == "sound": h = x
    elif z == "sound": h = y
    elif "unsupported" in (a, z): return "Unsupported", None
    elif a == "version": return f"Version({x})", None
    elif z == "version": return f"Version({y})", None
    elif "damaged" in (a, z): return "Damaged", None
    else: return "Unrecognized", None
    place = h.len - 12 - h.size
    there = b[place:place + 96] if place < len(b) else b""
    kind, d = parse(b[place:]) if place < len(b) else ("absent", None)
    if kind == "unsupported" or kind == "sound" and d.raw != h.raw: return "Conflict", None
    tail = "I" if kind == "sound" else "M" if len(b) - place < h.size else "D"
    t = b[place + h.size:place + h.size + 12] if place < len(b) else b""
    last = "M" if len(t) < 12 else "I" if t == trail(h.size) else "D"
    lead = "I" if a == "sound" else "D"
    good = bad = 0; at = h.size; no = 0; h.blocks = {}
    while no < h.B:
        size = min(h.block, h.S - no * h.block)
        if at + size + 4 > len(b): break
        if crc(h.raw[-4:] + struct.pack(">I", no) + b[at:at + size]) == b[at + size:at + size + 4]:
            good += 1; h.blocks[no] = b[at:at + size]
        else: bad += 1
        at += size + 4; no += 1
    whole = (lead, tail, last) == ("I", "I", "I") and len(b) == h.len and good == h.B
    return None, (h, f"F {h.raw.hex()} {lead}{tail}{last} {len(b) - h.len} {good} {bad} {h.B - good - bad} {str(whole).lower()} {h.S} {h.len}")
def line(b):
    e, r = read(b)
    return f"E {e}" if e else r[1]
def body(raw, shard):
    kind, h = parse(raw); assert kind == "sound"
    out = raw
    for no in range(h.B):
        p = shard[no * h.block:(no + 1) * h.block]
        out += p + crc(raw[-4:] + struct.pack(">I", no) + p)
    return out
def whole(raw, shard): return body(raw, shard) + raw + trail(len(raw))
def cases():
    data = bytes(range(1, 21))
    for kw in (dict(), dict(field=2, digest=hashlib.sha256(data).digest(), flags=1)):
        raw = head(**kw); good = whole(raw, data[:10]); mid = good[len(raw):-12 - len(raw)]
        # every value of every header byte but the checksum, in one copy, in the other, in both
        for at in range(len(raw) - 4):
            for v in range(256):
                r = bytearray(raw[:-4]); r[at] = v; r = seal(bytes(r))
                yield r + mid + r + trail(len(r)); yield r + mid + raw + trail(len(raw))
                if v % 5 == 0 or at < 12:
                    yield raw + mid + r + trail(len(r)); yield r; yield r + mid
        for cut in range(len(good) + 1): yield good[:cut]; yield good[cut:]
        for n in range(1, 130): yield good + bytes(n)
        for at in range(len(good)):
            for bit in range(8):
                g = bytearray(good); g[at] ^= 1 << bit; yield bytes(g)
        for t in range(0, 200): yield raw + mid + raw + trail(t)
    # limits
    ks = [0, 1, 2, 255, 256, 257, 65535, 65536, 65537, 2**31, 2**32 - 1]
    ns = [0, 1, 2, 255, 256, 2**16, 2**32 - 2, 2**32 - 1, 2**32, 2**32 + 1, 2**33 - 1, 2**33, 2**33 + 1, 2**34, 2**48, 2**48 + 1, 2**61 - 1, 2**61, 2**63,
          2**64 - 2**32, 2**64 - 1] + [2**64 - 1 - 8 * 2**32 - d for d in range(-40, 200, 3)]
    bs = [0, 1, 2, 3, 4, 5, 2**16, 2**31, 2**32 - 2, 2**32 - 1]
    for f, k, n, b, d in itertools.product((1, 2), ks, ns, bs, (0, 1)):
        for i in ((0, 1, 256 ** f - 1, 256 ** f) if n in (0, 1, 2**32) and b in (1, 2) else (1,)):
            yield head(f, d, b"q", k, i, n, b, bytes(32) if d else b"")
    for f in (1, 2):
        for k, b in ((1, 1), (1, 2), (3, 2), (256, 2), (1, 2**32 - 2)):
            h = 33; w = f
            # the largest lengths a header may state, around the point where it is refused
            for S in (2**32 * b, 2**64 - 1 - 2 * h - 12 - 4 * 2**32, 2**64 - 1 - 2 * h - 12):
                for d in range(-12, 13):
                    n = (S + d) * k
                    if 0 <= n < 2**64: yield head(f, 0, b"q", k, 0, n, b)
            # by bisection: the last length whose file fits u64
            lo, hi = 0, 2**64 - 1
            while hi - lo > 1:
                m = (lo + hi) // 2
                if parse(head(f, 0, b"q", k, 0, m, b))[0] == "sound": lo = m
                else: hi = m
            for n in range(max(0, lo - 9), min(2**64, lo + 10)): yield head(f, 0, b"q", k, 0, n, b)
    # hostile sizes with a whole tail: huge header, honest duplicate right after it
    for n, b in ((2**33, 2), (2**40, 2**20), (2**61, 2**32 - 2)):
        raw = head(1, 0, b"q", 1, 0, n, b); yield raw + raw + trail(len(raw)); yield raw + bytes(500) + raw + trail(len(raw))
def main():
    files = list(dict.fromkeys(cases()))
    cmd = sys.argv[1:]
    bad = 0; tally = {}; accepted = {}
    for a in range(0, len(files), 20000):
        part = files[a:a + 20000]
        given = b"".join(struct.pack(">II", 1, len(f)) + f for f in part)
        out = subprocess.run(cmd, input=given, stdout=subprocess.PIPE, check=True).stdout.decode().split("\n.\n")
        assert len(out) == len(part) + 1, (len(out), len(part))
        for f, text in zip(part, out):
            got = text.split("\n")[0]; want = line(f)
            key = want[:12] if want[0] == "E" else "F " + want.split()[2] + (" whole" if " true " in want else "")
            tally[key] = tally.get(key, 0) + 1
            if " true " in want: accepted.setdefault(want.split()[1], []).append(f)
            if got != want:
                bad += 1
                if bad < 6: print("DIFFERS", f.hex()[:400], "\n crate", got, "\n mine ", want)
    # one header and one content, one encoding: a whole file is what this writer makes
    twins = 0
    for raw, fs in accepted.items():
        for f in fs:
            h = read(f)[1][0]; twins += whole(h.raw, b"".join(h.blocks[i] for i in range(h.B))) != f
    print(len(files), "files, differences", bad, "; whole files", sum(map(len, accepted.values())), "not canonical", twins); print(tally)
    sys.exit(bad + twins > 0)
main()
