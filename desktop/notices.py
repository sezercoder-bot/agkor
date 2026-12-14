"""Append license texts from Cargo's locked dependency tree to stdout."""
import json
from pathlib import Path
import subprocess

metadata = subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1"]
)
for package in json.loads(metadata)["packages"]:
    if not package["source"]:
        continue
    folder = Path(package["manifest_path"]).parent
    notices = sorted(
        path for path in folder.iterdir()
        if path.is_file() and path.name.startswith(("LICENSE", "NOTICE"))
    )
    if not notices:
        raise SystemExit(f"Missing license for {package['name']}")
    print(f"\n{package['name']} {package['version']} ({package['license']})")
    for path in notices:
        print(path.name, path.read_text(encoding="utf-8"), sep="\n")
