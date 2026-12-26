"""Check that every download URL pinned for components is published.

Sends one HEAD request per URL from components/components.lock.json and
components/amneziawg-go/pins.json. Nothing is downloaded or executed. Reports
every failure at once so a missing release is visible before a release tag.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USER_AGENT = "bydlo-component-url-check"


def pinned(lock, pins):
    """Yield (label, url, expected size or None) for every pinned download."""
    for key, release in lock.items():
        yield f"{key} source", release["source"], None
        for library in ("openssl", "libcap-ng"):
            if library in release:
                yield f"{key} {library} source", release[library]["source"], None
        # Built by the release workflow from the pinned sources below; never published.
        if "build" in release:
            continue
        for target, asset in release["assets"].items():
            if "build" in asset:
                continue
            yield f"{key} {target}", asset["url"], asset.get("size")
    yield "amneziawg-go pins source", pins["source"]["url"], None
    yield "amneziawg-go pins wintun", pins["wintun"]["url"], None


def head(url):
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        length = response.headers.get("Content-Length")
        return response.status, int(length) if length and length.isdigit() else None


def check(entries, fetch=head):
    """Return failure messages; an empty list means every URL is available."""
    failures = []
    seen = set()
    for label, url, size in entries:
        if not url.startswith("https://"):
            failures.append(f"{label}: not an https URL: {url}")
            continue
        if (url, size) in seen:
            continue
        seen.add((url, size))
        try:
            status, length = fetch(url)
        except urllib.error.HTTPError as error:
            failures.append(f"{label}: HTTP {error.code} {url}")
            continue
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            failures.append(f"{label}: {error} {url}")
            continue
        if status != 200:
            failures.append(f"{label}: HTTP {status} {url}")
        elif size is not None and length is not None and length != size:
            failures.append(f"{label}: size {length}, lock file says {size}: {url}")
    return failures


def main():
    lock = json.loads((ROOT / "components/components.lock.json").read_text(encoding="utf-8"))
    pins = json.loads((ROOT / "components/amneziawg-go/pins.json").read_text(encoding="utf-8"))
    entries = list(pinned(lock, pins))
    failures = check(entries)
    for failure in failures:
        print(f"::error::{failure}" if "GITHUB_ACTIONS" in os.environ else failure)
    print(f"{len(entries) - len(failures)} of {len(entries)} pinned URLs available")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
