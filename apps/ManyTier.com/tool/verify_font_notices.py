#!/usr/bin/env python3
"""Check exact font notices and preserved font bytes in a site/distribution.

Every directory under the given root that holds a PROVENANCE.json is checked:
its OFL.txt must match the recorded licence digest and every installed font
must match its recorded digest. Families that record
installed_font_files_sha256 list their installed files there; the brand
families install the WOFF2 entries of source_font_files_sha256.
"""
import hashlib
import json
from pathlib import Path
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


root = Path(sys.argv[1])
expected = set(sys.argv[2:])
families = sorted(path.parent for path in root.glob("*/PROVENANCE.json"))
found = {directory.name for directory in families}
if not families or (expected and found != expected):
    raise ValueError(f"expected font families {sorted(expected) or 'any'} under {root}, found {sorted(found)}")
checked = 0
for directory in families:
    family = directory.name
    provenance = json.loads((directory / "PROVENANCE.json").read_text())
    if digest(directory / "OFL.txt") != provenance["license"]["sha256"]:
        raise ValueError(f"{family} license drift")
    fonts = provenance.get("installed_font_files_sha256")
    if fonts is None:
        fonts = {name: value for name, value in provenance["source_font_files_sha256"].items() if name.endswith(".woff2")}
        if len(fonts) != 2:
            raise ValueError(f"{family} must declare both installed WOFF2 fonts")
    if not fonts:
        raise ValueError(f"{family} declares no installed fonts")
    for name, value in fonts.items():
        if Path(name).name != name or digest(directory / name) != value:
            raise ValueError(f"{family}/{name} font drift")
        checked += 1
print(f"Verified font license digests and {checked} installed font files in {len(families)} families")
