#!/usr/bin/env python3
"""Shard files, sets and votes of reed-solomon-core, written from docs/TECHNICAL.md alone.

It shares no code with the crate and uses the standard library only. `check(said)` runs the
probe `said`, which prints what the crate says of the same files, and compares every line.

    python3 -I reference.py <path of the said binary> [cases] [seed]
"""

import hashlib
import itertools
import random
import struct
import subprocess
import sys
from functools import lru_cache

# --- CRC-32C: polynomial 0x1EDC6F41, reflected input and output, all ones before and after.


def crc32c(data):
    register = 0xFFFFFFFF
    for byte in data:
        register ^= int(f"{byte:08b}"[::-1], 2) << 24
        for _ in range(8):
            register = ((register << 1) ^ (0x1EDC6F41 if register >> 31 else 0)) & 0xFFFFFFFF
    return int(f"{register ^ 0xFFFFFFFF:032b}"[::-1], 2)


assert crc32c(b"123456789") == 0xE3069283
_TABLE = []
for _byte in range(256):
    _c = _byte
    for _ in range(8):
        _c = (_c >> 1) ^ (0x82F63B78 if _c & 1 else 0)
    _TABLE.append(_c)


def crc(data):
    """The same checksum by a table, checked against the long division above."""
    register = 0xFFFFFFFF
    for byte in data:
        register = (register >> 8) ^ _TABLE[(register ^ byte) & 255]
    return register ^ 0xFFFFFFFF


for _n in range(40):
    _sample = bytes((_n * 37 + i * 101) & 255 for i in range(_n))
    assert crc(_sample) == crc32c(_sample)

# --- The two fields of the file format.


@lru_cache(maxsize=None)
def mul8(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return product


@lru_cache(maxsize=1 << 18)
def mul16(a, b):
    """(a1 x + a0)(b1 x + b0) with x^2 = 2x + 128 over GF(256)."""
    a1, a0, b1, b0 = a >> 8, a & 255, b >> 8, b & 255
    high = mul8(a1, b1)
    x1 = mul8(a1, b0) ^ mul8(a0, b1) ^ mul8(2, high)
    x0 = mul8(a0, b0) ^ mul8(128, high)
    return x1 << 8 | x0


class Field:
    def __init__(self, number):
        self.number = number
        self.width = number
        self.order = 256 if number == 1 else 65536
        self.mul = mul8 if number == 1 else mul16

    @lru_cache(maxsize=1 << 16)
    def inv(self, a):
        """a^(order - 2)."""
        assert a
        result, power, exponent = 1, a, self.order - 2
        while exponent:
            if exponent & 1:
                result = self.mul(result, power)
            power = self.mul(power, power)
            exponent >>= 1
        return result

    def symbols(self, data):
        w = self.width
        return [int.from_bytes(data[i : i + w], "big") for i in range(0, len(data), w)]

    def bytes(self, symbols):
        return b"".join(s.to_bytes(self.width, "big") for s in symbols)


FIELDS = {1: Field(1), 2: Field(2)}


@lru_cache(maxsize=1 << 16)
def weights(number, points, target):
    """The Lagrange weights L_i(target) over `points`."""
    f = FIELDS[number]
    out = []
    for x in points:
        top = bottom = 1
        for other in points:
            if other != x:
                top = f.mul(top, target ^ other)
                bottom = f.mul(bottom, x ^ other)
        out.append(f.mul(top, f.inv(bottom)))
    return out


def shard_at(field, sources, target):
    """Shard `target` from `sources`, pairs of an index and bytes."""
    lines = [field.symbols(data) for _, data in sources]
    w = weights(field.number, tuple(i for i, _ in sources), target)
    out = []
    for column in zip(*lines):
        value = 0
        for coefficient, symbol in zip(w, column):
            value ^= field.mul(coefficient, symbol)
        out.append(value)
    return field.bytes(out)


# --- The file.


def up(a, b):
    return -(-a // b)


class Header:
    """The facts and the index as numbers, whatever they are."""

    def __init__(self, field, ident, k, index, data_len, block, digest=None, version=1, flags=None):
        self.field, self.ident, self.k, self.index = field, ident, k, index
        self.data_len, self.block, self.digest = data_len, block, digest
        self.version = version
        self.flags = (1 if digest is not None else 0) if flags is None else flags

    def facts(self):
        return (self.field, self.ident, self.k, self.data_len, self.block, self.digest)

    def raw(self):
        body = b"SHRD" + bytes([self.version, self.field, self.flags, len(self.ident)]) + self.ident
        body += struct.pack(">IIQI", self.k, self.index, self.data_len, self.block)
        body += self.digest or b""
        return body + struct.pack(">I", crc(body))

    def valid(self):
        if self.version != 1 or self.field not in FIELDS or self.flags & 0xFE:
            return False
        f = FIELDS[self.field]
        if not 1 <= len(self.ident) <= 32 or not 1 <= self.k <= f.order or self.index >= f.order:
            return False
        if self.block == 0 or self.block % f.width:
            return False
        if self.blocks() > 1 << 32 or self.file_len() >= 1 << 64:
            return False
        return self.digest is None or self.data_len < 1 << 61

    def shard_len(self):
        width = FIELDS[self.field].width
        return up(up(self.data_len, self.k), width) * width

    def blocks(self):
        return up(self.shard_len(), self.block)

    def length(self):
        return 32 + len(self.ident) + (32 if self.digest is not None else 0)

    def file_len(self):
        return 2 * self.length() + self.shard_len() + 4 * self.blocks() + 12

    def file(self, shard):
        raw = self.raw()
        out = [raw]
        for number, at in enumerate(range(0, len(shard), self.block)):
            piece = shard[at : at + self.block]
            out += [piece, struct.pack(">I", crc(raw[-4:] + struct.pack(">I", number) + piece))]
        return b"".join(out) + raw + trailer(len(raw))


def trailer(length):
    body = b"SHRT" + struct.pack(">I", length)
    return body + struct.pack(">I", crc(body))


def write(field, ident, k, data, block, with_digest, indexes):
    digest = hashlib.sha256(data).digest() if with_digest else None
    first = Header(field, ident, k, 0, len(data), block, digest)
    assert first.valid()
    size, f = first.shard_len(), FIELDS[field]
    chunks = [data[i * size : (i + 1) * size].ljust(size, b"\0") for i in range(k)]
    sources = list(enumerate(chunks))
    files = []
    for index in indexes:
        shard = chunks[index] if index < k else shard_at(f, sources, index)
        files.append(Header(field, ident, k, index, len(data), block, digest).file(shard))
    return files


def header_at(data):
    """What stands at the start of `data`: ("sound", Header), ("unsupported", length),
    ("version", number), ("damaged",) or ("absent",)."""
    if data[:4] != b"SHRD":
        return ("absent",)
    if len(data) < 5:
        return ("damaged",)
    if data[4] != 1:
        return ("version", data[4])
    if len(data) < 8:
        return ("damaged",)
    field, flags, size = data[5:8]
    length = 32 + size + (32 if flags & 1 else 0)
    if not 1 <= size <= 32 or len(data) < length:
        return ("damaged",)
    if crc(data[: length - 4]) != int.from_bytes(data[length - 4 : length], "big"):
        return ("damaged",)
    if field not in FIELDS or flags & 0xFE:
        return ("unsupported", length)
    k, index, data_len, block = struct.unpack(">IIQI", data[8 + size : 28 + size])
    digest = data[28 + size : 60 + size] if flags & 1 else None
    header = Header(field, data[8 : 8 + size], k, index, data_len, block, digest)
    return ("sound", header) if header.valid() else ("damaged",)


def header_at_end(data):
    if len(data) < 12:
        return ("absent",)
    last = data[-12:]
    length = int.from_bytes(last[4:8], "big")
    if last[:4] != b"SHRT":
        return ("absent",)
    if trailer(length) != last or not 33 <= length <= 96 or len(data) - 12 < length:
        return ("damaged",)
    found = header_at(data[len(data) - 12 - length : -12])
    if found[0] == "sound":
        header = found[1]
        fits = header.length() == length and header.file_len() == len(data)
        return found if fits else ("damaged",)
    if found[0] == "unsupported":
        return found if found[1] == length else ("damaged",)
    return found if found[0] == "version" else ("damaged",)


class Reading:
    """A file as read, or `error`."""

    def __init__(self, data):
        self.data, self.error, self.header = data, None, None
        start, end = header_at(data), header_at_end(data)
        a, b = start[0], end[0]
        if a == b == "sound" and start[1].raw() != end[1].raw():
            self.error = "Conflict"
        elif a == "unsupported" and b == "sound":
            self.error = "Conflict"
        elif "sound" in (a, b):
            self.header = start[1] if a == "sound" else end[1]
        elif "unsupported" in (a, b):
            self.error = "Unsupported"
        elif "version" in (a, b):
            self.error = f"Version({start[1] if a == 'version' else end[1]})"
        elif "damaged" in (a, b):
            self.error = "Damaged"
        else:
            self.error = "Unrecognized"
        if self.error:
            return
        header, raw = self.header, self.header.raw()
        # The place of the duplicate follows from the header.
        place = header.file_len() - 12 - len(raw)
        there = data[place:]
        found = header_at(there)
        if found[0] == "unsupported" or (found[0] == "sound" and found[1].raw() != raw):
            self.error, self.header = "Conflict", None
            return
        tail = "I" if found[0] == "sound" else "M" if len(there) < len(raw) else "D"
        end12 = data[place + len(raw) : place + len(raw) + 12]
        last = "M" if len(end12) < 12 else "I" if end12 == trailer(len(raw)) else "D"
        self.frame = ("I" if a == "sound" else "D") + tail + last
        self.extra = len(data) - header.file_len()
        self.state, self.held = "", {}
        size, at = header.shard_len(), len(raw)
        for number in itertools.count():
            length = min(header.block, size - number * header.block)
            if length <= 0 or at + length + 4 > len(data):
                break
            piece, given = data[at : at + length], data[at + length : at + length + 4]
            holds = crc(raw[-4:] + struct.pack(">I", number) + piece).to_bytes(4, "big") == given
            self.state += "I" if holds else "D"
            if holds:
                self.held[number] = piece
            at += length + 4
        self.missing = header.blocks() - len(self.state)
        self.whole = self.frame == "III" and self.extra == 0 and set(self.state) <= {"I"} and not self.missing

    def line(self):
        if self.error:
            return f"file error {self.error}"
        extra = f"{self.extra:+d}" if self.extra else "0"
        return (
            f"file {self.header.raw().hex()} {self.frame} {extra} {self.state}. {self.missing} "
            f"{str(self.whole).lower()}"
        )


# --- Sets.


def text(items):
    items = [str(i) for i in items]
    return ",".join(items) if items else "-"


class FileSet:
    def __init__(self, members):
        """`members`: (index, position, Reading), sorted."""
        self.members = sorted(members, key=lambda m: m[:2])
        self.header = self.members[0][2].header
        self.f = FIELDS[self.header.field]
        self.k, self.blocks = self.header.k, self.header.blocks()
        self.reach = max(len(r.state) for _, _, r in self.members)
        self.indexes = sorted({i for i, _, _ in self.members})
        # Per block: the undisputed holders and the disputed shards with their copies.
        self.at, self.disputed = [], []
        for number in range(self.reach):
            copies = {}
            for index, position, reading in self.members:
                if number in reading.held:
                    copies.setdefault(index, []).append((position, reading.held[number]))
            holders, open_ = [], []
            for index in sorted(copies):
                same = len({data for _, data in copies[index]}) == 1
                (holders if same else open_).append((index, copies[index]))
            self.at.append(holders)
            self.disputed.append(open_)

    def name(self):
        raw, at = self.header.raw(), 12 + len(self.header.ident)
        return (raw[:at] + raw[at + 4 : -4]).hex()

    def counts(self):
        return [len(holders) for holders in self.at]

    def ready(self):
        if len(self.indexes) < self.k:
            return f"Shards:{len(self.indexes)}:{self.k}"
        short = [n for n, held in enumerate(self.counts()) if held < self.k]
        count = len(short) + self.blocks - self.reach
        if count:
            return f"Blocks:{count}:{(short + [self.reach])[0]}"
        return None

    def size(self, number):
        """Bytes of block `number`."""
        return min(self.header.block, self.header.shard_len() - number * self.header.block)

    def make(self, targets):
        """({target: shard}, steps) or the text of the refusal."""
        refusal = self.ready()
        if refusal:
            return refusal, 0
        made, steps, basis = {t: b"" for t in targets}, 0, None
        for number, holders in enumerate(self.at):
            held = [(i, copies[0][1]) for i, copies in holders]
            lowest, spare = held[: self.k], held[self.k :]
            now = [i for i, _ in lowest]
            if now != basis:
                basis = now
                steps += self.k**2
            differing = [i for i, d in spare if shard_at(self.f, lowest, i) != d]
            if differing:
                return f"Inconsistent:{number}:{text(now)}:{text(differing)}", 0
            have, work = dict(held), len(spare)
            for t in made:
                if t not in have:
                    work += 1
                made[t] += have[t] if t in have else shard_at(self.f, lowest, t)
            steps += work * self.k * (self.size(number) // self.f.width + 64)
        return made, steps

    def rebuilt(self):
        made, steps = self.make(range(self.k)) if not self.ready() else (self.ready(), 0)
        if isinstance(made, str):
            return f"error {made}"
        joined = b"".join(made[i] for i in range(self.k))
        data, rest = joined[: self.header.data_len], joined[self.header.data_len :]
        if any(rest):
            return "error Padding"
        found = hashlib.sha256(data).digest()
        stated = self.header.digest
        if stated is not None and stated != found:
            return f"error Digest:{stated.hex()}:{found.hex()}"
        bare = self.counts().count(self.k)
        digest = "unchecked" if stated is None else stated.hex()
        return f"{data.hex() or '-'} {digest} {bare} {steps}"

    def repairs(self):
        targets = list(range(min(self.k + 3, self.f.order, 8)))
        made, steps = self.make(targets)
        if isinstance(made, str):
            return f"error {made}"
        h = self.header
        files = [
            Header(h.field, h.ident, h.k, t, h.data_len, h.block, h.digest).file(made[t])
            for t in targets
        ]
        return f"{steps} {text(f.hex() for f in files)}"

    def words(self, holders, open_, size):
        """Every word that 2w + u <= m - k accepts, as the sorted wrong holders and the copies
        that differ, by trying every choice of k holders."""
        spare, seen, first = len(holders) - self.k, {}, None
        for chosen in itertools.combinations(holders, self.k):
            source = [(i, c[0][1]) for i, c in chosen]
            wrong = []
            for i, copies in holders:
                if shard_at(self.f, source, i) != copies[0][1]:
                    wrong.append(i)
            if first is None or not wrong:
                first = wrong
            if 2 * len(wrong) <= spare or not wrong:
                against, unsupported = [], 0
                for i, copies in open_:
                    word = shard_at(self.f, source, i)
                    differ = [(i, p) for p, d in copies if d != word]
                    against += differ
                    unsupported += len(differ) == len(copies)
                word = tuple(shard_at(self.f, source, i) for i in range(self.k))
                seen[word] = (wrong, against, unsupported)
            if not wrong:
                break
        return seen

    def vote(self):
        outvoted, open_blocks, steps, work, used = {}, [], 0, 0, None
        k = self.k
        for number, (holders, open_) in enumerate(zip(self.at, self.disputed)):
            m, d = len(holders), len(open_)
            if m < k:
                continue
            r, s = m - k, self.size(number) // self.f.width
            t = r // 2
            if r:
                indexes = [i for i, _ in holders]
                if indexes != used:
                    used = indexes
                    work += m * m
                    steps += m * m
                work += r * m * (s + 64)
                steps += r * m * (s + 64)
                if t:
                    work += s * r * (t + 1) + min(s, t + 1) * (4 * m + 64) * (r + 1)
            judge = k * k + d * k * (s + 64) if d else 0
            work += judge
            words = self.words(holders, open_, s)
            # Holders of which too many differ from every word establish none.
            if not words:
                open_blocks.append(number)
                steps += self.search(holders, r, t, s) if t else 0
                continue
            steps += judge + (self.search(holders, r, t, s) if t else 0)
            fits = [w for w in words.values() if 2 * len(w[0]) + w[2] <= r]
            assert len(fits) <= 1, "two words pass the rule"
            if fits:
                wrong, against, _ = fits[0]
                named = against + [(i, p) for i, copies in holders if i in wrong for p, _ in copies]
                for row in named:
                    outvoted.setdefault(row, []).append(number)
            elif all(w[0] for w in words.values()):
                open_blocks.append(number)
        rows = (f"{i}:{p}:{'/'.join(map(str, b))}" for (i, p), b in sorted(outvoted.items()))
        self.named = {p for _, p in outvoted}
        return f"vote {text(rows)} open={text(open_blocks)} steps={steps} work={work}"

    def search(self, holders, r, t, s):
        """Steps of the columns looked at and searched, column by column."""
        m, w, known, steps = len(holders), self.f.width, set(), 0
        for at in range(0, s * w, w):
            column = [(i, c[0][1][at : at + w]) for i, c in holders]
            best = None
            for chosen in itertools.combinations(column, self.k):
                wrong = {i for i, d in column if shard_at(self.f, list(chosen), i) != d}
                if len(wrong) <= t:
                    best = wrong
                    break
            if best == set():
                continue
            steps += r * (t + 1)
            if best is not None and best <= known:
                continue
            steps += (4 * m + 64) * (r + 1)
            if best is None or len(known | best) > t:
                return steps
            known |= best
        return steps

    def rest(self):
        left = [m for m in self.members if m[1] not in self.named]
        if not left:
            return f"rest 0 {self.blocks}"
        other = FileSet(left)
        short = sum(held < self.k for held in other.counts()) + self.blocks - other.reach
        return f"rest {len(left)} {short}"

    def lines(self, shared):
        out = [f"set {self.name()} shared={str(shared).lower()}"]
        own = [i for i, _, _ in self.members]
        for index, position, _ in self.members:
            out.append(f"member {position} {index} {str(own.count(index) > 1).lower()}")
        for index in self.indexes:
            blocks = [n for n, rows in enumerate(self.disputed) if index in dict(rows)]
            if blocks:
                files = sorted({p for n in blocks for p, _ in dict(self.disputed[n])[index]})
                out.append(f"dispute {index} {len(blocks)} {blocks[0]} {text(files)} {text(blocks)}")
        counts = self.counts()
        short = [n for n, held in enumerate(counts) if held < self.k]
        if self.blocks > self.reach:
            short.append(self.reach)
        lost = sum(held < self.k for held in counts) + self.blocks - self.reach
        first = f"Some({short[0]})" if short else "None"
        out.append(
            f"coverage {len(self.indexes)} {self.k} {self.blocks} {lost} {first} {counts.count(self.k)}"
        )
        runs = []
        for number, held in enumerate(counts):
            if runs and runs[-1][2] == held:
                runs[-1][1] = number + 1
            else:
                runs.append([number, number + 1, held])
        if self.blocks > self.reach:
            if runs and runs[-1][2] == 0:
                runs[-1][1] = self.blocks
            else:
                runs.append([self.reach, self.blocks, 0])
        out.append(f"stretches {text(f'{a}-{b}:{h}' for a, b, h in runs)}")
        out.append(f"rebuilt {self.rebuilt()}")
        out.append(f"repairs {self.repairs()}")
        out.append(self.vote())
        out.append(self.rest())
        return out


def describe(files):
    readings = [Reading(data) for data in files]
    out = [r.line() for r in readings]
    groups = {}
    for position, reading in enumerate(readings):
        if not reading.error:
            groups.setdefault(reading.header.facts(), []).append((reading.header.index, position, reading))
    sets = []
    for facts, members in groups.items():
        shared = sum(other[1] == facts[1] for other in groups) > 1
        sets.append(FileSet(members).lines(shared))
    # The order of the sets is not described; they are compared by their names.
    return out, sorted(sets)


# --- Cases.

BIG = [0, 1, 2, 3, 4, 255, 256, 257, 65535, 65536, 65537, 1 << 31, (1 << 32) - 2, (1 << 32) - 1]
LONG = BIG + [1 << 32, (1 << 32) + 1, 3 << 32, 1 << 61, (1 << 61) - 1, 1 << 63, (1 << 64) - (1 << 35), (1 << 64) - 1]


def shard_of(header, file):
    size, block, at, out = header.shard_len(), header.block, header.length(), b""
    while len(out) < size:
        piece = min(block, size - len(out))
        out += file[at : at + piece]
        at += piece + 4
    return out


def random_case(rnd, stats, wide=False):
    files = []
    ident = bytes(rnd.randrange(256) for _ in range(rnd.choice([1, 1, 2, 8, 32])))
    for number in range(rnd.choice([1, 1, 1, 2])):
        field = rnd.choice([1, 2])
        k = rnd.choice([1, 2, 2, 3, 3, 4])
        block = rnd.choice([1, 2, 3, 4, 8]) * field
        length = rnd.choice([0, 1, 2, k, k * block - 1, k * block, k * block + 1, rnd.randrange(60)])
        data = bytes(rnd.randrange(256) for _ in range(max(0, length)))
        with_digest = rnd.random() < 0.4
        spares = rnd.choice([0, 1, 1, 2, 3, 4])
        if wide:  # More wrong files at once, for the search of the vote.
            k, spares = rnd.choice([1, 2, 3]), rnd.choice([5, 6, 7])
        pool = range(k + spares) if rnd.random() < 0.7 else rnd.sample(range(256 ** field), k + spares)
        indexes = list(pool)
        whole = write(field, ident, k, data, block, with_digest, indexes)
        digest = hashlib.sha256(data).digest() if with_digest else None
        # A bias per set, so that some piles are nearly right and some full of wrong files.
        wrong, copies = rnd.choice([0, 0.1, 0.3, 0.6]), rnd.choice([0, 0.2, 0.5])
        for index, file in zip(indexes, whole):
            header = Header(field, ident, k, index, len(data), block, digest)
            for _ in range(1 + (rnd.random() < copies) + (rnd.random() < copies)):
                files.append(change(rnd, header, file, stats) if rnd.random() < wrong else file)
        if with_digest and rnd.random() < 0.1:
            # Files that agree on other data than the digest they state.
            other = bytes(rnd.randrange(256) for _ in data)
            files = []
            for index, file in zip(indexes, write(field, ident, k, other, block, True, indexes)):
                own = Header(field, ident, k, index, len(other), block, hashlib.sha256(other).digest())
                files.append(Header(field, ident, k, index, len(data), block, digest).file(shard_of(own, file)))
    rnd.shuffle(files)
    return files or [b""]


def change(rnd, header, file, stats):
    kind = rnd.choice(["forge", "forge", "forge", "flip", "cut", "long", "lead", "tail", "header", "splice", "unread", "version"])
    stats[kind] = stats.get(kind, 0) + 1
    raw = header.raw()
    if kind == "forge":
        shard = bytearray(shard_of(header, file))
        for _ in range(rnd.choice([1, 1, 2, 6])):
            if shard:
                shard[rnd.randrange(len(shard))] ^= rnd.choice([1, 2, rnd.randrange(1, 256)])
        return header.file(bytes(shard))
    if kind == "flip":
        out = bytearray(file)
        for _ in range(rnd.choice([1, 2, 4])):
            out[rnd.randrange(len(out))] ^= 1 << rnd.randrange(8)
        return bytes(out)
    if kind == "cut":
        return file[: rnd.randrange(len(file) + 1)]
    if kind == "long":
        return file + rnd.choice([b"\0", bytes(rnd.randrange(90)), file, trailer(len(raw)), raw + trailer(len(raw))])
    if kind == "lead":
        return bytes(len(raw)) + file[len(raw) :]
    if kind == "tail":
        return file[: -12 - len(raw)] + bytes(rnd.randrange(12 + len(raw) + 1))
    if kind == "version":
        out = bytearray(file)
        out[rnd.choice([4, len(file) - 12 - len(raw) + 4])] = rnd.randrange(256)
        return bytes(out)
    other = hostile(rnd, header)
    if kind == "unread":
        other.field, other.flags = rnd.choice([(3, other.flags), (0, other.flags), (other.field, other.flags | 1 << rnd.randrange(1, 8))])
    if kind == "splice":
        start, end = rnd.choice([(raw, other.raw()), (other.raw(), raw)])
        return start + file[len(raw) : -12 - len(raw)] + end + trailer(rnd.choice([len(end), len(raw)]))
    middle = shard_of(header, file)
    whole = other.file(middle) if 0 < other.block else other.raw()
    return whole if rnd.random() < 0.5 else whole[: rnd.randrange(len(whole) + 1)]


def hostile(rnd, header):
    """The header with some facts replaced by any value, its checksum right."""
    values = dict(field=header.field, ident=header.ident, k=header.k, index=header.index,
                  data_len=header.data_len, block=header.block, digest=header.digest)
    for name in rnd.sample(["k", "index", "data_len", "block", "ident", "digest", "field"], rnd.choice([1, 1, 2, 3])):
        values[name] = {
            "k": lambda: rnd.choice(BIG), "index": lambda: rnd.choice(BIG), "block": lambda: rnd.choice(BIG),
            "data_len": lambda: rnd.choice(LONG), "field": lambda: rnd.choice([1, 2]),
            "ident": lambda: bytes(rnd.choice([1, 2, 31, 32])), "digest": lambda: rnd.choice([None, bytes(32)]),
        }[name]()
    return Header(**values)


def systematic():
    """Each truncation, one byte more, one changed byte, and every pair of ends."""
    for field, k, block, length, with_digest in [(1, 3, 4, 25, False), (2, 2, 4, 21, True), (1, 2, 3, 0, False), (1, 1, 5, 11, True)]:
        data = bytes(range(7, 7 + length))
        files = write(field, b"id", k, data, block, with_digest, range(k + 2))
        for file in files[:1] + files[-1:]:
            for cut in range(len(file) + 1):
                yield files[1:] + [file[:cut]]
                yield [file[cut:]]
            for at in range(len(file)):
                yield files[1:] + [file[:at] + bytes([file[at] ^ 0x40]) + file[at + 1 :]]
            for extra in range(1, 60):
                yield [file + bytes(extra)]
        # Every kind of start with every kind of end, in place and behind a tail.
        digest = hashlib.sha256(data).digest() if with_digest else None
        own = Header(field, b"id", k, k + 1, length, block, digest)
        raw, body = own.raw(), files[-1]
        middle = body[len(raw) : -12 - len(raw)]
        other = Header(field, b"id", k, 0, length, block, digest).raw()
        longer = Header(field, b"idx", k, 0, length, block, digest).raw()
        unread = Header(3, b"id", k, k + 1, length, block, digest).raw()
        unread_long = Header(3, b"idx", k, k + 1, length, block, digest).raw()
        flagged = Header(field, b"id", k, 0, length, block, digest, flags=(2 | (digest is not None))).raw()
        zero = Header(field, b"id", 0, k + 1, length, block, digest).raw()
        later = raw[:4] + b"\2" + raw[5:]
        later_end = raw[:4] + b"\3" + raw[5:]
        bad = raw[:9] + bytes([raw[9] ^ 1]) + raw[10:]
        none = bytes(len(raw))
        kinds = [raw, other, longer, unread, unread_long, flagged, zero, later, later_end, bad, none]
        for start in kinds:
            for end in kinds:
                for last in [trailer(len(end)), trailer(len(raw)), b"SHRT" + bytes(8), trailer(97), bytes(12), b""]:
                    for gap in [b"", bytes(5)]:
                        yield [start + middle + end + gap + last]
                yield [start + middle + end[:-1]]
                yield [body + end + trailer(len(end))]
        # Another whole header at the end that exactly describes the longer file.
        for grow in range(0, 80):
            wide = Header(field, b"id", 1, 0, grow, 64, digest)
            yield [raw + middle + bytes(max(0, wide.file_len() - len(raw) * 2 - len(middle) - 12)) + wide.raw() + trailer(len(wide.raw()))]


def writer_cases():
    for field in (1, 2):
        w = field
        for k in (1, 2, 3, 7, 16):
            for block in (w, 2 * w, 3 * w, 64 * w, 1000 * w):
                lengths = {0, 1, 2, k - 1, k, k + 1, k * w, k * block - 1, k * block - w, k * block, k * block + 1, k * block + w, 3 * k * block + 5, 777}
                for length in sorted(n for n in lengths if 0 <= n <= 6000):
                    for with_digest in (0, 1):
                        yield field, k, bytes([k, block & 255]) * (1 + (length % 16)), length, block, with_digest
    yield 1, 256, b"most", 1000, 8, 1
    yield 2, 300, b"wide", 5000, 16, 1


def run(said, cases):
    given = "".join(line + "\n" for line, _ in cases)
    done = subprocess.run([said], input=given.encode(), stdout=subprocess.PIPE, check=True)
    answers = done.stdout.decode().split("end\n")
    assert answers.pop() == "" and len(answers) == len(cases)
    return answers


def main():
    said, count, seed = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 3000, int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rnd, different, tally = random.Random(seed), 0, {}
    # What this writer writes against what the crate writes.
    cases, files_seen = [], 0
    for field, k, ident, length, block, with_digest in writer_cases():
        data = bytes((i * 73 + (i >> 8) * 5 + length) & 255 for i in range(length))
        top = FIELDS[field].order
        indexes = sorted({0, k - 1, min(k, top - 1), min(k + 1, top - 1), 200 % top, top - 1})
        line = f"W {field} {k} {ident.hex()} {data.hex() or '-'} {block} {with_digest} {text(indexes)}"
        cases.append((line, write(field, ident, k, data, block, with_digest, indexes)))
    for (line, files), answer in zip(cases, run(said, cases)):
        files_seen += len(files)
        if answer != "".join(f"file {f.hex()}\n" for f in files):
            different += 1
            print("WRITER DIFFERS", line[:200])
    print(f"writer: {len(cases)} sets, {files_seen} files compared byte for byte")
    # What the crate reads against what this reader reads.
    stats, worst = {}, (0, 0)
    for name, source in [("systematic", systematic()), ("random", (random_case(rnd, stats) for _ in range(count))),
                         ("wide", (random_case(rnd, stats, True) for _ in range(count // 8)))]:
        total = files_total = 0
        while batch := list(itertools.islice(source, 1000)):
            cases = [("R " + " ".join(f.hex() or "-" for f in files), files) for files in batch]
            for (line, files), answer in zip(cases, run(said, cases)):
                total += 1
                files_total += len(files)
                lines = answer.splitlines()
                size, number, peak, micros = map(int, lines.pop()[2:].split())
                worst = max(worst, ((peak - 2000 * number) / (size + 1), peak))
                expected, sets = describe(files)
                cut = lines[len(files) :]
                starts = [i for i, l in enumerate(cut) if l.startswith("set ")] + [len(cut)]
                got = sorted(cut[a:b] for a, b in zip(starts, starts[1:]))
                for l in lines:
                    key = " ".join(l.split()[:3]) if "error" in l else l.split()[0]
                    key = key.split(":")[0].split("(")[0]
                    if l.startswith("vote "):
                        tally["vote names files"] = tally.get("vote names files", 0) + (not l.startswith("vote - "))
                        tally["vote leaves open"] = tally.get("vote leaves open", 0) + ("open=- " not in l)
                    tally[key] = tally.get(key, 0) + 1
                if lines[: len(files)] != expected or got != sets:
                    different += 1
                    if different < 6:
                        print("READER DIFFERS", line[:3000])
                        for a, b in zip(lines[: len(files)] + sum(got, []), expected + sum(sets, [])):
                            if a != b:
                                print("  crate    ", a[:600], "\n  reference", b[:600])
        print(f"{name}: {total} piles, {files_total} files")
    print("changes made:", dict(sorted(stats.items())))
    print("answers met:", dict(sorted(tally.items())))
    print(f"largest heap beyond 2000 bytes a file: {worst[0]:.2f} times the bytes given ({worst[1]} bytes)")
    print("differences:", different)
    sys.exit(different != 0)


if __name__ == "__main__":
    main()
