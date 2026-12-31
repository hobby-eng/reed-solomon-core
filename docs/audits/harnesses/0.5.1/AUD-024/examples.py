"""Wrap all published Rust snippets as tests, preserving the example text."""
import re
from pathlib import Path

count = 0
for name in ("README.md", "docs/API.md"):
    text = Path(name).read_text(encoding="utf-8")
    for match in re.finditer(r"^\x60{3}rust\n(.*?)^\x60{3}$", text, re.M | re.S):
        line = text.count("\n", 0, match.start()) + 1
        print(f"#[test]\nfn example_{Path(name).stem.lower()}_{line}()"
              " -> Result<(), Box<dyn std::error::Error>> {")
        print(match[1])
        if name == "README.md":
            print("main()?;")
        print("Ok(())\n}")
        count += 1
if count != 10:
    raise ValueError(f"Expected 10 Rust examples in the tagged documents, saw {count}")
