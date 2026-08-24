#!/usr/bin/env python3
"""
Confluence compliance roll-up (Confluence Server / Data Center, REST API v1).

Reads a "consolidated" Confluence page that contains a table with one link per row
pointing at a requirements page. For each linked page it parses the requirements
table(s), collects every requirement that is still open (Pending or PIR), and copies
the requirement cell and its status cell - with their original formatting intact -
into an extra column on the consolidated page.

Re-running the script overwrites that column, so it is safe to schedule.

    pip install requests beautifulsoup4

    set CONFLUENCE_BASE_URL=https://confluence.example.com
    set CONFLUENCE_TOKEN=<personal access token>     (or CONFLUENCE_USER + CONFLUENCE_PASSWORD)

    python confluence_rollup.py --whoami
    python confluence_rollup.py --page 123456789 --dry-run
    python confluence_rollup.py --page "https://confluence.example.com/display/SPACE/Roll-up"
"""

from __future__ import annotations

import argparse
import csv
import html as html_lib
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# --------------------------------------------------------------------------------------
# Defaults - tweak these to match your page wording, or override on the command line.
# --------------------------------------------------------------------------------------

REQUIREMENT_HEADERS = ["requirement", "control", "description", "item", "check"]
STATUS_HEADERS = ["status", "compliance", "compliant", "comply", "result"]

OPEN_VALUES = ["Pending", "PIR"]      # statuses treated as still open
RESULT_COLUMN = "Pending Requirements"

MACRO_STATUS = "status"               # Confluence status macro (the coloured lozenge)
GREY = "rgb(122,134,154)"             # Confluence's standard subtle grey


# --------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------

def norm(text: Optional[str]) -> str:
    """Lower-case and collapse whitespace/nbsp - used for all header/status matching."""
    if not text:
        return ""
    return re.sub(r"\s+", " ", text.replace("\xa0", " ")).strip().lower()


def cell_text(cell) -> str:
    return re.sub(r"\s+", " ", cell.get_text(" ", strip=True).replace("\xa0", " ")).strip()


def esc(text: str) -> str:
    return html_lib.escape(text, quote=False)


def find_macro(node, name: str):
    return node.find("ac:structured-macro", attrs={"ac:name": name})


def macro_param(macro, name: str) -> str:
    param = macro.find("ac:parameter", attrs={"ac:name": name})
    return cell_text(param) if param else ""


def status_of(cell) -> str:
    """Status of a cell: the status macro's title if present, else the plain text."""
    macro = find_macro(cell, MACRO_STATUS)
    if macro:
        title = macro_param(macro, "title")
        if title:
            return title
    return cell_text(cell)


def row_cells(row) -> list:
    """Direct td/th children only, so nested tables do not leak into the row."""
    return row.find_all(["td", "th"], recursive=False)


def header_index(headers: list, candidates: Iterable) -> Optional[int]:
    """Exact header match first, then substring - keeps 'Comment' from stealing 'Comply'."""
    cands = [norm(c) for c in candidates]
    for i, h in enumerate(headers):
        if h in cands:
            return i
    for i, h in enumerate(headers):
        if any(c and c in h for c in cands):
            return i
    return None


def inner_markup(cell, page_title: str = "", space_key: str = "") -> str:
    """
    The cell's contents as storage-format markup, preserving paragraphs, line breaks,
    bullet lists, formatting and macros exactly as authored on the source page.

    Two things are rewritten on the way out:
      - ac:macro-id is dropped, so copied macros do not collide with the originals
      - ri:attachment gains an ri:page pointing back at the source page, so images and
        file links keep resolving once they live on a different page
    """
    clone = BeautifulSoup(str(cell), "html.parser")
    root = clone.find(["td", "th"]) or clone

    for tag in root.find_all(True):
        if tag.has_attr("ac:macro-id"):
            del tag["ac:macro-id"]

    if page_title:
        for att in root.find_all("ri:attachment"):
            if not att.find("ri:page"):
                ref = clone.new_tag("ri:page")
                ref["ri:content-title"] = page_title
                if space_key:
                    ref["ri:space-key"] = space_key
                att.append(ref)

    return "".join(str(c) for c in root.contents).strip()


# --------------------------------------------------------------------------------------
# Confluence client
# --------------------------------------------------------------------------------------

class ConfluenceError(RuntimeError):
    pass


class Confluence:
    def __init__(self, base_url: str, token: str = "", user: str = "", password: str = "",
                 verify=True, timeout: int = 30):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify
        if token:
            self.session.headers["Authorization"] = "Bearer " + token
        elif user:
            self.session.auth = (user, password)
        else:
            raise ConfluenceError("No credentials: set CONFLUENCE_TOKEN or CONFLUENCE_USER/PASSWORD.")
        self.session.headers["Accept"] = "application/json"
        retry = Retry(total=4, backoff_factor=1.0,
                      status_forcelist=[429, 500, 502, 503, 504],
                      allowed_methods=["GET", "PUT", "HEAD"])
        self.session.mount("http://", HTTPAdapter(max_retries=retry))
        self.session.mount("https://", HTTPAdapter(max_retries=retry))
        self._cache = {}

    # -- low level -------------------------------------------------------------------
    def _call(self, method: str, path: str, **kw) -> requests.Response:
        url = path if path.startswith("http") else self.base + path
        resp = self.session.request(method, url, timeout=self.timeout, **kw)
        if resp.status_code >= 400:
            raise ConfluenceError("%s %s -> HTTP %s: %s" % (method, url, resp.status_code, resp.text[:300]))
        return resp

    # -- content ---------------------------------------------------------------------
    def page_by_id(self, page_id: str) -> dict:
        if page_id in self._cache:
            return self._cache[page_id]
        data = self._call("GET", "/rest/api/content/" + str(page_id),
                          params={"expand": "body.storage,version,space"}).json()
        self._cache[page_id] = data
        return data

    def page_by_title(self, space_key: str, title: str) -> dict:
        params = {"title": title, "expand": "body.storage,version,space", "limit": 5}
        if space_key:
            params["spaceKey"] = space_key
        results = self._call("GET", "/rest/api/content", params=params).json().get("results", [])
        if not results:
            raise ConfluenceError("No page titled %r in space %s" % (title, space_key or "(any)"))
        page = results[0]
        self._cache[page["id"]] = page
        return page

    def update_page(self, page: dict, storage: str, message: str) -> dict:
        payload = {
            "id": page["id"],
            "type": page.get("type", "page"),
            "title": page["title"],
            "space": {"key": page["space"]["key"]},
            "version": {"number": page["version"]["number"] + 1,
                        "minorEdit": True,
                        "message": message},
            "body": {"storage": {"value": storage, "representation": "storage"}},
        }
        return self._call("PUT", "/rest/api/content/" + str(page["id"]),
                          json=payload,
                          headers={"Content-Type": "application/json"}).json()

    # -- link resolution -------------------------------------------------------------
    def resolve_href(self, href: str, default_space: str) -> dict:
        """Turn any Confluence link (absolute, relative, tiny, pageId, display/...) into a page."""
        url = href if href.startswith("http") else urljoin(self.base + "/", href.lstrip("/"))
        parsed = urlparse(url)

        page_id = parse_qs(parsed.query).get("pageId", [None])[0]
        if page_id:
            return self.page_by_id(page_id)

        m = re.search(r"/display/([^/]+)/([^/?#]+)", parsed.path)
        if m:
            space = unquote(m.group(1))
            title = unquote(m.group(2)).replace("+", " ")
            return self.page_by_title(space, title)

        m = re.search(r"/spaces/([^/]+)/pages/(\d+)", parsed.path)   # newer URL scheme
        if m:
            return self.page_by_id(m.group(2))

        # tiny link (/x/AbCd) or anything else: let Confluence redirect us, then retry once
        resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        final = resp.url
        if final and final != url:
            return self.resolve_href(final, default_space)
        raise ConfluenceError("Could not resolve link: " + href)

    def resolve_ac_link(self, ac_link, default_space: str) -> dict:
        ri = ac_link.find("ri:page")
        if not ri:
            raise ConfluenceError("ac:link without ri:page (attachment or user link?)")
        return self.page_by_title(ri.get("ri:space-key") or default_space,
                                  ri.get("ri:content-title") or "")


# --------------------------------------------------------------------------------------
# Parsing a requirements page
# --------------------------------------------------------------------------------------

@dataclass
class Requirement:
    markup: str          # requirement cell, storage format, exactly as authored
    text: str            # same cell flattened, for logging and CSV
    status: str          # status as plain text, e.g. "Pending"
    status_markup: str   # status cell, storage format (keeps the original lozenge colour)


@dataclass
class RowResult:
    row_index: int
    title: str = ""
    url: str = ""
    items: list = field(default_factory=list)
    total: int = 0
    error: str = ""


def parse_requirements(page: dict, open_values: list, cfg) -> tuple:
    """Return (open requirements, total requirement rows seen) for one page."""
    title = page.get("title", "")
    space = page.get("space", {}).get("key", "")
    soup = BeautifulSoup(page["body"]["storage"]["value"], "html.parser")
    open_set = set(norm(v) for v in open_values)
    found = []
    total = 0

    for table in soup.find_all("table"):
        rows = [r for r in table.find_all("tr") if r.find_parent("table") is table]
        if not rows:
            continue

        # Header row = first row that has a <th>, else the first row.
        head_row = next((r for r in rows if r.find("th", recursive=False)), rows[0])
        headers = [norm(cell_text(c)) for c in row_cells(head_row)]

        i_status = header_index(headers, cfg.status_headers)
        if i_status is None:
            continue                                     # not a requirements table

        # The requirement column: forced by --requirement-column, else matched on the
        # header wording, else simply the first column.
        if cfg.requirement_column:
            i_req = cfg.requirement_column - 1
        else:
            i_req = header_index(headers, cfg.requirement_headers)
            if i_req is None or i_req == i_status:
                i_req = 0

        for row in rows[rows.index(head_row) + 1:]:
            cells = row_cells(row)
            if not cells or len(cells) <= max(i_status, i_req):
                continue
            status = status_of(cells[i_status])
            if not status:
                continue
            total += 1
            if norm(status) not in open_set:
                continue
            found.append(Requirement(
                markup=inner_markup(cells[i_req], title, space),
                text=cell_text(cells[i_req]),
                status=status,
                status_markup=inner_markup(cells[i_status], title, space),
            ))
    return found, total


# --------------------------------------------------------------------------------------
# Rendering the result cell (Confluence storage format)
# --------------------------------------------------------------------------------------

def status_macro(colour: str, title: str) -> str:
    return ('<ac:structured-macro ac:name="' + MACRO_STATUS + '">'
            '<ac:parameter ac:name="colour">' + colour + '</ac:parameter>'
            '<ac:parameter ac:name="title">' + esc(title) + '</ac:parameter>'
            '</ac:structured-macro>')


def grey(markup: str) -> str:
    return '<span style="color: ' + GREY + ';">' + markup + "</span>"


def expand_macro(title: str, body: str) -> str:
    return ('<ac:structured-macro ac:name="expand">'
            '<ac:parameter ac:name="title">' + esc(title) + "</ac:parameter>"
            "<ac:rich-text-body>" + body + "</ac:rich-text-body>"
            "</ac:structured-macro>")


def shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[:width - 1].rstrip() + "…"


def breakdown(items: list) -> str:
    """'2 Pending, 1 PIR' - in the order the statuses were first seen."""
    order, counts = [], {}
    for req in items:
        key = req.status
        if key not in counts:
            order.append(key)
            counts[key] = 0
        counts[key] += 1
    return ", ".join("%d %s" % (counts[k], k) for k in order)


def render_list(items: list) -> str:
    """Original status lozenge on its own line, then the requirement markup verbatim."""
    out = []
    for req in items:
        out.append("<p>" + (req.status_markup or esc(req.status)) + "</p>")
        out.append(req.markup or "<p>" + grey("(empty)") + "</p>")
    return "".join(out)


def render_table(items: list, cfg) -> str:
    """A nested two-column table mirroring the source: requirement | status."""
    out = ["<table><tbody><tr><th>" + esc(cfg.result_column_requirement) + "</th>"
           "<th>" + esc(cfg.result_column_status) + "</th></tr>"]
    for req in items:
        out.append("<tr><td>" + (req.markup or "") + "</td>"
                   "<td>" + (req.status_markup or esc(req.status)) + "</td></tr>")
    out.append("</tbody></table>")
    return "".join(out)


def render_compact(items: list) -> str:
    """One line per requirement, flattened - for a column you scan rather than read."""
    lines = ["%s &#8211; %s" % (esc(shorten(r.text, 60)), esc(r.status)) for r in items]
    return "<p>" + "<br />".join(lines) + "</p>"


def footer(result: RowResult, n: int, cfg) -> str:
    if not cfg.show_timestamp:
        return ""
    bits = []
    if result.total:
        bits.append("%d of %d open" % (n, result.total) if n
                    else "%d requirements, none open" % result.total)
    bits.append("checked " + datetime.now().strftime("%d %b %Y, %H:%M"))
    return "<p>" + grey(esc(" · ".join(bits))) + "</p>"


def render_cell(result: RowResult, cfg) -> str:
    if result.error:
        return ("<p>" + status_macro("Red", "ERROR") + "</p>"
                "<p>" + grey(esc(result.error)) + "</p>")

    n = len(result.items)

    # No status column recognised - say so rather than implying a clean bill of health.
    if result.total == 0:
        return ("<p>" + status_macro("Grey", "NO DATA") + "</p>"
                "<p>" + grey("No requirements table recognised on this page.") + "</p>")

    if n == 0:
        return "<p>" + status_macro("Green", "ALL CLEAR") + "</p>" + footer(result, 0, cfg)

    colour = "Red" if n >= cfg.red_threshold else "Yellow"
    header = "<p>" + status_macro(colour, "%d OPEN" % n) + "</p>"
    mix = breakdown(result.items)
    if mix and " " in mix.replace(", ", ""):        # only worth showing when mixed
        header += "<p>" + grey(esc(mix)) + "</p>"

    items = result.items[:cfg.max_items]
    hidden = n - len(items)

    if cfg.layout == "compact":
        body = render_compact(items)
    elif cfg.layout == "table":
        body = render_table(items, cfg)
    else:
        body = render_list(items)

    if hidden:
        body += "<p>" + grey(esc("+ %d more" % hidden)) + "</p>"

    if cfg.collapse:
        body = expand_macro("Show %d open" % len(items), body)

    return header + body + footer(result, n, cfg)


def set_cell_html(cell, markup: str) -> None:
    cell.clear()
    frag = BeautifulSoup(markup, "html.parser")
    for child in list(frag.contents):
        cell.append(child.extract())


# --------------------------------------------------------------------------------------
# Main work
# --------------------------------------------------------------------------------------

def pick_consolidated_table(soup):
    """The consolidated table = the table on the page holding the most page links."""
    best, best_links = None, 0
    for table in soup.find_all("table"):
        links = len(table.find_all("a", href=True)) + len(table.find_all("ac:link"))
        if links > best_links:
            best, best_links = table, links
    if best is None or best_links == 0:
        raise ConfluenceError("No table with links found on the consolidated page.")
    return best


def run(cfg) -> int:
    verify = cfg.ca_bundle if cfg.ca_bundle else (not cfg.insecure)
    if cfg.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    cf = Confluence(cfg.base_url, token=cfg.token, user=cfg.user, password=cfg.password,
                    verify=verify, timeout=cfg.timeout)

    if cfg.whoami:
        me = cf._call("GET", "/rest/api/user/current").json()
        print("Connected to %s" % cf.base)
        print("Authenticated as: %s (%s)" % (me.get("displayName", "?"),
                                             me.get("username") or me.get("userKey", "?")))
        if not cfg.page:
            return 0

    page = cf.page_by_id(cfg.page) if cfg.page.isdigit() else cf.resolve_href(cfg.page, "")
    space = page["space"]["key"]
    print("Consolidated page: %s (id=%s, space=%s, v%s)"
          % (page["title"], page["id"], space, page["version"]["number"]))
    print("Counting as open: %s" % ", ".join(cfg.open_values))

    soup = BeautifulSoup(page["body"]["storage"]["value"], "html.parser")
    table = pick_consolidated_table(soup)
    rows = [r for r in table.find_all("tr") if r.find_parent("table") is table]

    head_row = next((r for r in rows if r.find("th", recursive=False)), rows[0])
    headers = [norm(cell_text(c)) for c in row_cells(head_row)]

    # Column that holds the result. Reuse it if it already exists, else append one.
    i_result = header_index(headers, [cfg.result_column])
    if i_result is None:
        i_result = len(headers)
        th = soup.new_tag("th")
        th.string = cfg.result_column
        head_row.append(th)
        headers.append(norm(cfg.result_column))
        print("Adding new column '%s' at position %d" % (cfg.result_column, i_result + 1))
    else:
        print("Reusing existing column '%s' at position %d" % (cfg.result_column, i_result + 1))

    results = []
    for idx, row in enumerate(rows[rows.index(head_row) + 1:], start=1):
        cells = row_cells(row)
        if not cells:
            continue
        result = RowResult(row_index=idx)

        # Find the first link in the row, ignoring the result column itself.
        target = None
        for ci, cell in enumerate(cells):
            if ci == i_result:
                continue
            anchor = cell.find("a", href=True)
            if anchor:
                target = ("href", anchor["href"], cell_text(anchor) or cell_text(cell))
                break
            ac = cell.find("ac:link")
            if ac:
                ri = ac.find("ri:page")
                title = (ri.get("ri:content-title") if ri else "") or cell_text(cell)
                target = ("ac", ac, title)
                break

        if target is None:
            result.error = "no link found in this row"
        else:
            kind, ref, label = target
            result.title = label
            try:
                linked = cf.resolve_href(ref, space) if kind == "href" else cf.resolve_ac_link(ref, space)
                if str(linked["id"]) == str(page["id"]):
                    raise ConfluenceError("link points back at the consolidated page")
                result.title = linked["title"]
                result.url = cf.base + linked.get("_links", {}).get("webui", "")
                result.items, result.total = parse_requirements(linked, cfg.open_values, cfg)
            except ConfluenceError as exc:
                result.error = str(exc)
            except Exception as exc:                       # never lose the whole run over one row
                result.error = "%s: %s" % (type(exc).__name__, exc)

        results.append(result)
        if result.error:
            flag = "ERROR: " + result.error
        elif result.items:
            flag = "%d open / %d total  (%s)" % (len(result.items), result.total,
                                                 breakdown(result.items))
        else:
            flag = "%d open / %d total" % (0, result.total)
        print("  row %3d  %-50s  %s" % (idx, result.title[:50], flag))

        # Pad short rows, then write the result cell.
        while len(row_cells(row)) <= i_result:
            row.append(soup.new_tag("td"))
        set_cell_html(row_cells(row)[i_result], render_cell(result, cfg))

    total_open = sum(len(r.items) for r in results)
    errors = [r for r in results if r.error]
    print("\n%d rows, %d open requirements, %d errors" % (len(results), total_open, len(errors)))

    if cfg.csv:
        with open(cfg.csv, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)
            writer.writerow(["Source page", "URL", "Requirement", "Status"])
            for r in results:
                if r.error:
                    writer.writerow([r.title, r.url, "ERROR: " + r.error, ""])
                for req in r.items:
                    writer.writerow([r.title, r.url, req.text, req.status])
        print("CSV written: " + cfg.csv)

    if cfg.dry_run:
        print("\nDry run - consolidated page NOT modified.")
        if cfg.save_html:
            with open(cfg.save_html, "w", encoding="utf-8") as fh:
                fh.write(str(soup))
            print("Proposed storage body written to " + cfg.save_html)
        return 1 if (errors and cfg.fail_on_error) else 0

    cf.update_page(page, str(soup),
                   "Roll-up: %d open across %d pages" % (total_open, len(results)))
    print("Updated -> version %d" % (page["version"]["number"] + 1))
    return 1 if (errors and cfg.fail_on_error) else 0


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------

def parse_args(argv: list) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--page", help="Consolidated page: numeric ID or full URL")
    p.add_argument("--whoami", action="store_true",
                   help="Verify connectivity and credentials, then continue (or exit if no --page)")
    p.add_argument("--base-url", default=os.getenv("CONFLUENCE_BASE_URL", ""),
                   help="e.g. https://confluence.example.com (env CONFLUENCE_BASE_URL)")
    p.add_argument("--token", default=os.getenv("CONFLUENCE_TOKEN", ""), help="env CONFLUENCE_TOKEN")
    p.add_argument("--user", default=os.getenv("CONFLUENCE_USER", ""), help="env CONFLUENCE_USER")
    p.add_argument("--password", default=os.getenv("CONFLUENCE_PASSWORD", ""), help="env CONFLUENCE_PASSWORD")

    p.add_argument("--dry-run", action="store_true", help="Report only; do not write the page")
    p.add_argument("--save-html", metavar="FILE", help="With --dry-run, dump the proposed storage body")
    p.add_argument("--csv", metavar="FILE", help="Also export every open requirement to CSV")
    p.add_argument("--fail-on-error", action="store_true", help="Exit 1 if any row failed")

    p.add_argument("--open", dest="open_values", nargs="+", default=OPEN_VALUES,
                   metavar="STATUS",
                   help="Statuses treated as open (default: " + " ".join(OPEN_VALUES) + ")")
    p.add_argument("--pending", dest="open_values", nargs="+", help=argparse.SUPPRESS)
    p.add_argument("--result-column", default=RESULT_COLUMN)
    p.add_argument("--requirement-column", type=int, metavar="N",
                   help="Force the requirement column by position (1 = first). "
                        "Default: match the header wording, else the first column")
    p.add_argument("--requirement-headers", nargs="+", default=REQUIREMENT_HEADERS)
    p.add_argument("--status-headers", nargs="+", default=STATUS_HEADERS)

    p.add_argument("--layout", choices=["list", "table", "compact"], default="list",
                   help="list: status lozenge then the requirement, formatting preserved (default). "
                        "table: nested requirement/status table. "
                        "compact: one flattened line each")
    p.add_argument("--collapse", action="store_true",
                   help="Hide the detail behind an expand toggle; the count lozenge stays visible")
    p.add_argument("--result-column-requirement", default="Requirement",
                   help="Header of the requirement column in --layout table")
    p.add_argument("--result-column-status", default="Status",
                   help="Header of the status column in --layout table")
    p.add_argument("--max-items", type=int, default=25, help="Max requirements copied per cell")
    p.add_argument("--red-threshold", type=int, default=5, help="Open count that turns the lozenge red")
    p.add_argument("--no-timestamp", dest="show_timestamp", action="store_false")

    p.add_argument("--insecure", action="store_true", help="Skip TLS verification (internal CA)")
    p.add_argument("--ca-bundle", help="Path to a CA bundle PEM")
    p.add_argument("--timeout", type=int, default=30)

    cfg = p.parse_args(argv)
    if not cfg.page and not cfg.whoami:
        p.error("--page is required (or use --whoami on its own to test credentials)")
    if not cfg.base_url:
        p.error("--base-url (or CONFLUENCE_BASE_URL) is required")
    if not cfg.token and not cfg.user:
        p.error("Provide --token (PAT) or --user/--password")
    if cfg.requirement_column is not None and cfg.requirement_column < 1:
        p.error("--requirement-column is 1-based")
    return cfg


def main() -> int:
    cfg = parse_args(sys.argv[1:])
    try:
        return run(cfg)
    except ConfluenceError as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
