#!/usr/bin/env python3
"""Check whether the ManyTier crate names are still free on crates.io.

Run this right before publishing. It queries the read-only crates.io API for
the six manytier-* package names and the six former zerotier-* names, prints
one line per name, and exits 0 only when every name is free. Exit 1 means at
least one name is taken, exit 2 means a lookup failed and the answer is unknown.
An available name is not a reservation.
"""
import json
import sys
import time
import urllib.error
import urllib.request

USER_AGENT = "manymath-maintenance/1.0 (+https://github.com/ManyMath)"
SUFFIXES = ("crypto", "protocol", "node", "service", "ffi", "cli")
NAMES = [f"manytier-{s}" for s in SUFFIXES] + [f"zerotier-{s}" for s in SUFFIXES]
API = "https://crates.io/api/v1/crates/"


def lookup(name):
    request = urllib.request.Request(API + name, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            crate = json.load(response)["crate"]
            return "taken", f"max_version {crate.get('max_version')}, updated {crate.get('updated_at')}"
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return "free", ""
        return "error", f"HTTP {error.code}"
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
        return "error", str(error)


def main():
    results = {}
    for name in NAMES:
        status, detail = lookup(name)
        results[name] = status
        print(f"{name:20} {status}" + (f" ({detail})" if detail else ""))
        time.sleep(1)  # crates.io asks crawlers for at most one request per second
    print(f"checked {len(NAMES)} names at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    if "error" in results.values():
        return 2
    return 1 if "taken" in results.values() else 0


if __name__ == "__main__":
    sys.exit(main())
