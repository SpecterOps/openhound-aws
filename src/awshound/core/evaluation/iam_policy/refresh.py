"""Maintainer-only scraper that regenerates the bundled IAM action catalog.

Run via ``scripts/refresh_iam_actions.py``. This is NOT imported at runtime —
the engine loads the committed snapshot via :meth:`ActionCatalog.load_bundled`.
It scrapes the AWS Service Authorization Reference directly (the action list is
factual AWS documentation), so no GPL-licensed data or code is involved.

Depends on ``beautifulsoup4`` (a maintainer/dev dependency, not a runtime one).
"""

from __future__ import annotations

import re
import time
import urllib.request
from pathlib import Path

from bs4 import BeautifulSoup

from awshound.core.evaluation.iam_policy.catalog import save_snapshot

_BASE = "https://docs.aws.amazon.com/service-authorization/latest/reference/"
_INDEX = _BASE + "reference_policies_actions-resources-contextkeys.html"

_PREFIX_RE = re.compile(r"service prefix:\s*<code[^>]*>\s*([a-z0-9_-]+)\s*</code>", re.I)
_LIST_LINK_RE = re.compile(r'href="\./(list_[a-z0-9]+\.html)"', re.I)
_ACTION_NAME_RE = re.compile(r"^[A-Za-z0-9]+$")


def service_page_paths(index_html: str) -> list[str]:
    """Return the de-duplicated ``list_*.html`` service-page filenames, in order."""
    seen: dict[str, None] = {}
    for match in _LIST_LINK_RE.finditer(index_html):
        seen.setdefault(match.group(1), None)
    return list(seen)


def parse_service_page(html: str) -> tuple[str | None, dict[str, str]]:
    """Parse one service page into ``(service_prefix, {action: access_level})``."""
    prefix_match = _PREFIX_RE.search(html)
    prefix = prefix_match.group(1).lower() if prefix_match else None

    soup = BeautifulSoup(html, "html.parser")
    actions: dict[str, str] = {}
    for table in soup.find_all("table"):
        headers = [th.get_text(strip=True).lower() for th in table.find_all("th")]
        if not ({"actions", "access level"} <= set(headers)):
            continue
        for row in table.find_all("tr"):
            cells = [c.get_text(" ", strip=True) for c in row.find_all("td")]
            if len(cells) < 3:
                continue
            name = cells[0].split()[0] if cells[0].split() else ""
            access = cells[2]
            # Action names are strictly alphanumeric; continuation rows (resource
            # types, condition keys) fail this and are skipped.
            if not _ACTION_NAME_RE.match(name) or not access:
                continue
            actions[name] = access
    return prefix, actions


def _fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as response:
        data: bytes = response.read()
    return data.decode("utf-8", "replace")


def scrape() -> dict[str, dict[str, str]]:
    """Scrape the full action catalog: ``{service: {action: access_level}}``."""
    index_html = _fetch(_INDEX)
    catalog: dict[str, dict[str, str]] = {}
    for path in service_page_paths(index_html):
        prefix, actions = parse_service_page(_fetch(_BASE + path))
        if prefix and actions:
            catalog.setdefault(prefix, {}).update(actions)
    return catalog


def main(out: Path | None = None) -> int:
    catalog = scrape()
    out = out or (Path(__file__).with_name("data") / "aws_actions.json.gz")
    save_snapshot(catalog, out, source=_INDEX, generated_at=int(time.time()))
    total = sum(len(a) for a in catalog.values())
    print(f"Wrote {len(catalog)} services / {total} actions to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
