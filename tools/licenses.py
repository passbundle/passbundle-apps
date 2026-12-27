#!/usr/bin/env python3
"""Writes app/assets/licenses.txt: the apps' own license, and those of the code
and data from others in them, but for what Flutter lists itself (its engine and the
Dart packages). Flutter puts the file in the list the app shows under
Licenses in Settings (app/pubspec.yaml, "licenses").

    python3 tools/licenses.py            # writes the file
    python3 tools/licenses.py --check    # fails if it isn't what this writes
    python3 tools/licenses.py --android app/build/app/outputs/sdk-dependencies/release/sdkDependencies.txt

In it are every Rust crate the lock files put in a program we ship, on every
system, and the texts in tools/licenses/others and in HERE. A crate that comes without a
license text stops this, until the text from its repository is in
tools/licenses, named as the repository is, with its address on the first
line. The last form reads what a release build for Android says is in it, and
fails on a library that tools/licenses/others doesn't name.

Nothing is fetched here: `cargo fetch --locked` in each crate's folder does
that first. CI runs the check (.github/workflows/ci.yml); a release only
packs the file.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MORE = ROOT / "tools/licenses"
OUT = ROOT / "app/assets/licenses.txt"
# Texts that are in the repository already, beside what they're for.
HERE = {
    "Apple's Password Manager Resources": "core/src/change_password/LICENSE-APPLE.md",
    "Google Sans Flex": "app/assets/fonts/GoogleSansFlex-OFL.txt",
    "PassBundle": "LICENSE",
}
TARGETS = [
    "aarch64-apple-darwin",
    "aarch64-apple-ios",
    "aarch64-linux-android",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-linux-android",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
]
NAMES = re.compile(r"licen[sc]e|copying|copyright|notice|unlicense", re.I)
LINE = "\n" + "-" * 80 + "\n"


def shipped(manifest):
    """The crates from others in what `manifest` builds: what runs, not what
    only builds or tests it."""
    found = {}
    for target in TARGETS:
        run = subprocess.run(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
             "--filter-platform", target, "--manifest-path", str(manifest)],
            stdout=subprocess.PIPE, encoding="utf-8", check=True,
        )
        data = json.loads(run.stdout)
        crates = {crate["id"]: crate for crate in data["packages"]}
        needs = {node["id"]: node["deps"] for node in data["resolve"]["nodes"]}
        todo = list(data["workspace_members"])
        seen = set(todo)
        while todo:
            for dep in needs[todo.pop()]:
                if dep["pkg"] not in seen and any(kind["kind"] is None for kind in dep["dep_kinds"]):
                    seen.add(dep["pkg"])
                    todo.append(dep["pkg"])
        found.update((name, crates[name]) for name in seen if crates[name]["source"])
    return found


def texts(crate):
    """The license texts that come with a crate, or the one in tools/licenses."""
    folder = Path(crate["manifest_path"]).parent
    files = [f for f in sorted(folder.iterdir()) if f.is_file() and NAMES.search(f.name) and f.suffix not in (".json", ".rs", ".toml")]
    license = crate["license"] or ""
    # Where the MIT license is one to choose, it's the one. A notice goes along.
    mit = [f for f in files if "mit" in f.name.lower()]
    if mit and " AND " not in license and re.search(r" OR |/", license):
        files = mit + [f for f in files if re.search(r"copyright|notice", f.name, re.I)]
    # A link to a file that isn't in the package is only that file's path.
    found = [text for f in files if len(text := f.read_text(encoding="utf-8", errors="replace")) > 200]
    if found:
        return found
    own = MORE / (re.sub(r"\.git$|/$", "", crate["repository"] or crate["name"]).split("/")[-1] + ".txt")
    return [own.read_text(encoding="utf-8")] if own.exists() else []


def written():
    names, missing = {}, set()

    def add(name, text):
        text = "\n".join(line.rstrip() for line in text.replace("\f", "\n").strip("\r\n").splitlines())
        names.setdefault(text, set()).add(name)

    for manifest in sorted(ROOT.glob("*/Cargo.toml")):
        for crate in shipped(manifest).values():
            found = texts(crate)
            if not found:
                missing.add(f"{crate['name']} {crate['version']} ({crate['license']}, {crate['repository']})")
            for text in found:
                if "MPL" in (crate["license"] or ""):
                    text = f"Its source: https://crates.io/crates/{crate['name']}\n\n{text}"
                add(crate["name"], text)
    if missing:
        sys.exit("licenses: no license text for:\n  " + "\n  ".join(sorted(missing)) + "\nHow to add one is at the top of tools/licenses.py.")
    for name, file in HERE.items():
        add(name, (ROOT / file).read_text(encoding="utf-8"))
    # The first lines, up to an empty one, are the names.
    for file in sorted((MORE / "others").glob("*.txt")):
        first, text = file.read_text(encoding="utf-8").split("\n\n", 1)
        for name in first.splitlines():
            add(name, text)
    parts = ["\n".join(sorted(who, key=str.casefold)) + "\n\n" + text for text, who in names.items()]
    return LINE.join(sorted(parts, key=str.casefold)) + "\n"


def android(listed):
    """Each library's group in a release build is named in others/."""
    groups = set(re.findall(r'groupId: "([^"]+)"', Path(listed).read_text(encoding="utf-8")))
    if not groups:
        sys.exit(f"licenses: no libraries in {listed}")
    known = " ".join(f.read_text(encoding="utf-8") for f in (MORE / "others").glob("*.txt"))
    # Flutter lists its own, and the crate rustls-platform-verifier-android is this one.
    groups -= {"io.flutter", "org.rustls"}
    missing = sorted(g for g in groups if ("androidx." if g.startswith("androidx.") else g + ":") not in known)
    if missing:
        sys.exit("licenses: not in tools/licenses/others: " + ", ".join(missing))
    print(f"Every library in the Android app is in the list: {len(groups)} groups.")


if sys.argv[1:2] == ["--android"]:
    android(sys.argv[2])
elif sys.argv[1:] == ["--check"]:
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != written():
        sys.exit("licenses: app/assets/licenses.txt is out of date: run python3 tools/licenses.py")
    print("app/assets/licenses.txt is what tools/licenses.py writes.")
else:
    OUT.write_text(written(), encoding="utf-8", newline="\n")
    print(f"{OUT}: {OUT.stat().st_size} bytes")
