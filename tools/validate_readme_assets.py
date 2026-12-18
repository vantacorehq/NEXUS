#!/usr/bin/env python3
"""Validate README-local links and the three generated animated demonstrations."""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
DASHBOARD = ROOT / "web" / "dashboard.html"
EXPECTED_SVGS = {
    "assets/nexus-cover.svg",
    "assets/architecture-map.svg",
    "assets/control-room-concept.svg",
}
EXPECTED_GIFS = {
    "assets/demos/event-fabric.gif",
    "assets/demos/policy-risk.gif",
    "assets/demos/evidence-ledger.gif",
}


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    markdown = README.read_text(encoding="utf-8")
    if r"\\n" in markdown:
        fail("README contains a literal escaped newline; repair the Markdown structure")
    if not DASHBOARD.is_file():
        fail("missing functional Control Room: web/dashboard.html")
    dashboard = DASHBOARD.read_text(encoding="utf-8")
    for endpoint in ("/v1/report", "/v1/events", "/v1/evidence/verify"):
        if endpoint not in dashboard:
            fail(f"Control Room does not reference required API endpoint: {endpoint}")
    if "sessionStorage" not in dashboard or "Authorization" not in dashboard:
        fail("Control Room must use tab-scoped token storage and bearer authentication")
    if re.search(r"<script\b[^>]*\bsrc=", dashboard, re.IGNORECASE):
        fail("Control Room must not load third-party scripts")
    print(f"OK web/dashboard.html: functional API surface, {len(dashboard):,} bytes")
    references = re.findall(r"!\[[^\]]*\]\(([^)]+)\)", markdown)
    markdown_links = re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", markdown)
    html_sources = re.findall(r"<img\b[^>]*?src=[\"']([^\"']+)[\"']", markdown, re.IGNORECASE)
    html_links = re.findall(r"<a\b[^>]*?href=[\"']([^\"']+)[\"']", markdown, re.IGNORECASE)
    local_refs = set()
    for raw in [*references, *markdown_links, *html_sources, *html_links]:
        parsed = urlsplit(raw.strip())
        if parsed.scheme or parsed.netloc:
            continue
        target = unquote(parsed.path)
        if not target:
            continue
        local_refs.add(target)
        if not (ROOT / target).is_file():
            fail(f"README references missing local asset: {target}")

    missing = (EXPECTED_GIFS | EXPECTED_SVGS) - local_refs
    if missing:
        fail(f"README does not reference required demo assets: {sorted(missing)}")

    for relative in sorted(EXPECTED_SVGS):
        content = (ROOT / relative).read_text(encoding="utf-8")
        if "<svg" not in content or "</svg>" not in content:
            fail(f"{relative} is not a complete SVG document")
        if len(content) < 1_000:
            fail(f"{relative} is unexpectedly small ({len(content)} bytes)")
        print(f"OK {relative}: SVG document, {len(content):,} bytes")

    for relative in sorted(EXPECTED_GIFS):
        path = ROOT / relative
        try:
            with Image.open(path) as image:
                if image.format != "GIF":
                    fail(f"{relative} is not encoded as GIF")
                if image.size != (960, 540):
                    fail(f"{relative} has unexpected dimensions {image.size}")
                if getattr(image, "n_frames", 1) < 12:
                    fail(f"{relative} is not a meaningful animation")
                if image.info.get("loop") != 0:
                    fail(f"{relative} must loop continuously")
                durations = []
                for frame_index in range(image.n_frames):
                    image.seek(frame_index)
                    durations.append(image.info.get("duration", 0))
                if not all(duration >= 60 for duration in durations):
                    fail(f"{relative} contains an invalid frame duration")
        except (OSError, ValueError) as error:
            fail(f"cannot decode {relative}: {error}")
        size = path.stat().st_size
        if size < 10_000:
            fail(f"{relative} is unexpectedly small ({size} bytes)")
        print(f"OK {relative}: 960x540, animated, {size:,} bytes")

    print("README visual assets and local image references are valid.")


if __name__ == "__main__":
    main()
