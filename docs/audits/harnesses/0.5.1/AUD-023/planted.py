"""Each rule that AUD-023-ARC001, ARC002, ARC003, ARC005 and ARC006 found without a test, left out alone
in a copy of the crate: a test has to fail for every one of them, and none for the crate as it is.

Usage, from the repository root: python3 docs/audits/harnesses/0.5.1/AUD-023/planted.py [PART PARTS]
With PART and PARTS it plants every PARTS-th fault from number PART on, so that several can run side
by side: each part has a copy and a build folder of its own, as Cargo can take the program of one
copy for that of another where they share one."""
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path.cwd()
PART, PARTS = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (0, 1)
WORK = ROOT / "target" / "planted" / str(PART)
COPY = WORK / "copy"

# A name, the file, the code as it is and what takes its place.
FAULTS = [
 ("unknown-of-two", "src/sharing.rs", "                        if named.is_some() {\n                            return Ok(ShareReport::Unknown);\n                        }\n", ""),
 ("group-places", "src/sharing/groups.rs", "|&(place, ..)| place);\n                        }", "|_| *at);\n                        }"),
 ("cyclic-bound", "src/cyclic/decode.rs", "if 2 * errors + rho > parity {", "if false && 2 * errors + rho > parity {"),
 ("cyclic-first", "src/cyclic/owned.rs", ".chain(number(word.first))", ".chain(number(0))"),
 ("cyclic-beta", "src/cyclic/owned.rs", ".chain(word.beta.to_le_bytes())", ".chain([0_u8; 2])"),
 ("cyclic-parity", "src/cyclic/owned.rs", ".chain(number(word.parity))", ".chain(number(0))"),
 ("cyclic-field", "src/cyclic/owned.rs", ".chain(word.field.tag())", ".chain([0_u8; 5])"),
 ("plan-field", "src/correct/plan.rs", ".chain(self.field().tag())", ".chain([0_u8; 5])"),
 ("plan-lengths", "src/correct/plan.rs", "        hash.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());\n", ""),
 ("repairs-zeros", "src/file/set.rs", "sink.outs.iter_mut().for_each(|out| out.fill(0))", "sink.outs.iter_mut().take(1).for_each(|out| out.fill(0))"),
 ("first-short", "src/file/set.rs", "first_short.get_or_insert(stretch.blocks.start);", "first_short = Some(stretch.blocks.start);"),
 ("dispute-files", "src/file/set/shards.rs", "*part |= held.intact.has(number);", "*part |= held.intact.has(number) || true;"),
 ("files-lengths", "src/file/writing.rs", "                    .iter()\n                    .all(|out| u64", "                    .iter()\n                    .take(1)\n                    .all(|out| u64"),
 ("block-lengths", "src/file/reading.rs", "own.len() == others.len() && differ == 0", "differ == 0"),
 ("trailer-length", "src/file/header.rs", "if header.as_bytes().len() == named\n                    && u64", "if u64"),
 ("strict-refuses", "src/strict.rs", "        match strict(REQUIRED, STACK, work) {", "        if true {\n            drop(work);\n            return Err(Shortfall::Unprotected);\n        }\n        match strict(REQUIRED, STACK, work) {"),
 # From here on the rules of AUD-023-ARC005, found by the check of the fixes.
 ("plan-indexes", "src/correct/plan.rs", "        hash.update(index.to_le_bytes());\n", "        let _ = index;\n"),
 ("plan-bound", "src/correct.rs", "        if 2 * length > self.spare {\n            return false;\n        }\n", ""),
 ("share-0-later", "src/sharing.rs", "shares.iter().any(|&(number, _)| number == 0)", "shares.iter().take(1).any(|&(number, _)| number == 0)"),
 ("group-number", "src/sharing/groups.rs", "                if !self.share_number(group.number) {\n                    return Err(CodeError::Index);\n                }\n                opened.push((group.number, group.sharing.secret(group.shares)?));", "                opened.push((group.number, group.sharing.secret(group.shares)?));"),
 ("marks-later", "src/correct/plan.rs", "marks.iter().any(outside)", "marks.iter().take(1).any(outside)"),
 ("symbols-later", "src/code.rs", "            .iter()\n            .fold(true, |all, stripe| all & self.field.canonical(stripe));", "            .iter()\n            .take(1)\n            .fold(true, |all, stripe| all & self.field.canonical(stripe));"),
 ("dispute-order", "src/file/set/shards.rs", "        files.sort_unstable();\n        let dispute = Dispute {", "        let dispute = Dispute {"),
 ("vote-order", "src/file/set/vote.rs", "        rows.sort_unstable_by_key(|(row, _)| (row.index, row.position));\n", ""),
 ("unread-length", "src/file/header.rs", "Some(Self::Unsupported(length)) if length == named =>", "Some(Self::Unsupported(length)) =>"),
 ("files-zeros", "src/file/writing.rs", "sink.outs.iter_mut().for_each(|out| out.fill(0));", "sink.outs.iter_mut().take(1).for_each(|out| out.fill(0));"),
 ("repairs-kept", "src/file/set.rs", "if made.is_err() && sink.begun {\n            sink.outs", "if made.is_err() {\n            sink.outs"),
 ("targets-later", "src/file/set.rs", "        for &index in indexes {\n            self.target(index)?;\n        }", "        for &index in indexes.iter().take(1) {\n            self.target(index)?;\n        }"),
 # From here on the rules of AUD-023-ARC006, found by the second check.
 ("group-number-secret", "src/sharing/groups.rs", "            for group in groups {\n                if !self.share_number(group.number) {", "            for group in groups {\n                if group.number == 0 {"),
 ("group-number-report", "src/sharing/groups.rs", "is reported as such and opens nothing.\n                if !self.share_number(group.number) {", "is reported as such and opens nothing.\n                if group.number == 0 {"),
 ("plan-order", "src/correct/plan.rs", "    for (index, bytes) in shards {\n        hash", "    let mut shards: Vec<_> = shards.collect();\n    shards.sort_by_key(|&(index, _)| index);\n    for (index, bytes) in shards {\n        hash"),
 ("group-first", "src/sharing/groups.rs", "            for group in groups {\n                if !self.share_number(group.number) {", "            if groups.iter().any(|group| !self.share_number(group.number)) {\n                return Err(CodeError::Index);\n            }\n            for group in groups {\n                if !self.share_number(group.number) {"),
 ("agrees-symbols", "src/code.rs", "        let recipe = self.recipe(target)?;\n        self.symbols(stripes)?;\n        if self.field.canonical(shard)", "        let recipe = self.recipe(target)?;\n        if self.field.canonical(shard)"),
 ("correct-late", "src/correct.rs", "            decoder.pass(shards, length, true);\n", "            decoder.pass(shards, length, true);\n            drop(roomy::<u8>(1).map_err(CodeError::from)?);\n"),
 ("cyclic-late", "src/cyclic/owned.rs", "            self.each_word(shards, (lost, &[]), &mut scratch, make)?;\n            Ok(Correction::Corrected", "            self.each_word(shards, (lost, &[]), &mut scratch, make)?;\n            drop(roomy::<u8>(1).map_err(CodeError::from)?);\n            Ok(Correction::Corrected"),
]


def run():
    """The names of the failed tests, or None when the copy does not compile."""
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / "target"), RUSTFLAGS="--cap-lints allow")
    command = ["cargo", "test", "--locked", "--no-fail-fast", "--lib", "--test", "suite"]
    command += ["--test", "full_heap"]
    done = subprocess.run(command, cwd=COPY, env=env, capture_output=True, text=True)
    text = done.stdout + done.stderr
    if "could not compile" in text or "test result:" not in text:
        print(text[-3000:])
        return None
    failed = set(re.findall(r"^test (\S+) \.\.\. FAILED", text, re.M))
    if "to rerun pass `--test full_heap`" in text or "`--test full_heap`" in text:
        failed.add("full_heap")
    if done.returncode and not failed:
        failed.add(f"cargo ended with {done.returncode}")
    return sorted(failed)


def main():
    assert (ROOT / "src/sharing/groups.rs").is_file(), "start it from the repository root"
    if COPY.exists():
        shutil.rmtree(COPY)
    COPY.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "clippy.toml", "README.md"):
        shutil.copy(ROOT / name, COPY)
    for name in ("src", "tests", "examples"):
        shutil.copytree(ROOT / name, COPY / name)
    (COPY / "docs").mkdir()
    for path in (ROOT / "docs").glob("*.md"):
        shutil.copy(path, COPY / "docs")
    failed = run()
    print("as it is:", "every test passes" if failed == [] else failed, flush=True)
    good = failed == []
    for name, file, old, new in FAULTS[PART::PARTS]:
        path = COPY / file
        text = path.read_text()
        assert text.count(old) == 1, f"{name}: the code has changed, adapt the fault"
        path.write_text(text.replace(old, new))
        failed = run()
        path.write_text(text)
        print("caught" if failed else "NOT CAUGHT", name, failed, flush=True)
        good = good and bool(failed)
    return 0 if good else 1


sys.exit(main())
