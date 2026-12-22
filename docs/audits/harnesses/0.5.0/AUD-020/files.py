"""Compare valid version 1 writes and quorum reads with the independent Python codec."""

import importlib.util
from pathlib import Path
import sys


def reference():
    root = Path(__file__).resolve().parent.parent
    path = root / "AUD-019" / "shard_files" / "reference.py"
    spec = importlib.util.spec_from_file_location("file_reference", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cases(ref):
    for field in (1, 2):
        for count in (1, 2, 3, 7):
            for block in (field, 3 * field, 32 * field):
                span = count * block
                sizes = {0, 1, span - 1, span, span + 1, 3 * span + 1}
                for size in sorted(sizes):
                    data = bytes((n * 53 + size) % 256 for n in range(size))
                    ident = b"RSC"
                    # Include a high parity index and a complete reconstruction
                    # that lacks shard zero. Pass holders in reverse order.
                    indexes = [*range(count), ref.FIELDS[field].order - 1]
                    for digest in (0, 1):
                        files = ref.write(
                            field, ident, count, data, block, digest, indexes
                        )
                        line = (
                            f"W {field} {count} {ident.hex()} {data.hex() or '-'}"
                            f" {block} {digest} {ref.text(indexes)}"
                        )
                        yield line, files


def compare(program):
    ref = reference()
    writes = list(cases(ref))
    reads = []
    for _, files in writes:
        for group in (files, files[:0:-1]):
            reads.append(("R " + " ".join(f.hex() for f in group), group))
    for (line, files), answer in zip(writes, ref.run(program, writes), strict=True):
        if answer != "".join(f"file {f.hex()}\n" for f in files):
            raise ValueError(f"writer mismatch for {line[:24]}")
    for i, ((_, files), answer) in enumerate(
        zip(reads, ref.run(program, reads), strict=True)
    ):
        lines = answer.splitlines()
        # The last line holds local resource measurements.
        lines.pop()
        readings, sets = ref.describe(files)
        if len(sets) != 1 or lines != readings + sets[0]:
            raise ValueError(f"reader mismatch for group {i}")
    print(f"{len(writes)} writes, {sum(len(f) for _, f in writes)} files, "
          f"{len(reads)} reads, all equal")


if __name__ == "__main__":
    compare(sys.argv[1])
