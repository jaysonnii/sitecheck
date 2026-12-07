#!/usr/bin/env python3
"""sitecheck: a quick website health audit for accessibility, AEO/SEO and security basics.

Usage:
    python sitecheck.py https://example.com            # audit a live site
    python sitecheck.py page.html                      # audit a local HTML file (no header checks)
    python sitecheck.py https://example.com --json     # machine readable output
    python sitecheck.py https://example.com --md report.md   # save a Markdown report
"""
import argparse
import json
import re
import sys
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

UA = "sitecheck/1.0 (+https://github.com/)"
TIMEOUT = 15

SEVERITY_WEIGHT = {"high": 10, "medium": 5, "low": 2}

SECURITY_HEADERS = {
    "strict-transport-security": ("high", "Forces HTTPS so browsers never fall back to plain HTTP."),
    "content-security-policy": ("high", "Limits where scripts can load from; the main defense against XSS."),
    "x-content-type-options": ("medium", "Set to 'nosniff' to stop MIME type sniffing."),
    "referrer-policy": ("low", "Controls how much of the URL leaks to other sites."),
    "permissions-policy": ("low", "Turns off browser features (camera, mic, geolocation) the site doesn't use."),
}
CLICKJACK_NOTE = "Blocks the page from being framed by other sites (clickjacking)."

VAGUE_LINK_TEXT = {"click here", "here", "read more", "learn more", "more", "explore", "get started", "link", "discuss"}


class Report:
    def __init__(self, target):
        self.target = target
        self.findings = []
        self.passes = []

    def fail(self, category, severity, title, detail, fix):
        self.findings.append(dict(category=category, severity=severity, title=title, detail=detail, fix=fix))

    def ok(self, category, title):
        self.passes.append(dict(category=category, title=title))

    def scores(self):
        out = {}
        cats = {f["category"] for f in self.findings} | {p["category"] for p in self.passes}
        for c in sorted(cats):
            penalty = sum(SEVERITY_WEIGHT[f["severity"]] for f in self.findings if f["category"] == c)
            out[c] = max(0, 100 - penalty)
        return out


# ---------------------------------------------------------------- fetching

def fetch(url):
    r = requests.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT, allow_redirects=True)
    return r


def load_target(target):
    """Return (html, headers or None, final_url or None)."""
    if re.match(r"^https?://", target):
        r = fetch(target)
        r.raise_for_status()
        return r.text, {k.lower(): v for k, v in r.headers.items()}, r.url
    with open(target, encoding="utf-8", errors="replace") as fh:
        return fh.read(), None, None


# ---------------------------------------------------------------- accessibility

def check_accessibility(soup, rep):
    cat = "Accessibility"

    html = soup.find("html")
    if not html or not html.get("lang"):
        rep.fail(cat, "medium", "Missing page language",
                 "<html> has no lang attribute, so screen readers may pronounce text wrong.",
                 'Add lang="en" to the <html> tag.')
    else:
        rep.ok(cat, f'Page language set ({html.get("lang")})')

    # images
    imgs = soup.find_all("img")
    no_alt = [i for i in imgs if i.get("alt") is None]
    if no_alt:
        rep.fail(cat, "high" if len(no_alt) > 3 else "medium", f"{len(no_alt)} image(s) missing alt text",
                 "Examples: " + ", ".join((i.get("src") or "?")[:60] for i in no_alt[:3]),
                 'Add alt="" for decorative images and a short description for meaningful ones.')
    elif imgs:
        rep.ok(cat, f"All {len(imgs)} images have alt attributes")

    # form fields need a real label, not just a placeholder
    labelled_ids = {l.get("for") for l in soup.find_all("label") if l.get("for")}
    bad_fields = []
    for f in soup.find_all(["input", "select", "textarea"]):
        if f.name == "input" and (f.get("type") or "text").lower() in {"hidden", "submit", "button", "reset", "image"}:
            continue
        has_label = (
            (f.get("id") and f.get("id") in labelled_ids)
            or f.find_parent("label") is not None
            or f.get("aria-label")
            or f.get("aria-labelledby")
            or f.get("title")
        )
        if not has_label:
            bad_fields.append(f.get("placeholder") or f.get("name") or f.get("type") or f.name)
    if bad_fields:
        rep.fail(cat, "high", f"{len(bad_fields)} form field(s) without a label",
                 "Fields that rely only on placeholder text: " + ", ".join(f'"{x}"' for x in bad_fields[:5]),
                 "Give each field a visible <label for=...>, or at least an aria-label. Placeholders vanish when typing and many screen readers skip them.")
    else:
        rep.ok(cat, "All form fields are labelled")

    # buttons and links need an accessible name
    nameless = []
    for el in soup.find_all(["a", "button"]):
        text = el.get_text(" ", strip=True)
        if not text and not el.get("aria-label") and not el.get("title") and not el.find("img", alt=True):
            nameless.append(el.name + (f' href="{el.get("href")}"' if el.get("href") else ""))
    if nameless:
        rep.fail(cat, "medium", f"{len(nameless)} link(s)/button(s) with no accessible name",
                 "Examples: " + "; ".join(nameless[:3]),
                 "Add visible text or an aria-label so screen reader users know what it does.")

    # vague link text
    vague = sorted({a.get_text(" ", strip=True) for a in soup.find_all("a")
                    if a.get_text(" ", strip=True).lower() in VAGUE_LINK_TEXT})
    if vague:
        rep.fail(cat, "low", "Vague link or button text",
                 "Found: " + ", ".join(f'"{v}"' for v in vague),
                 'Say where the link goes ("See Starter pricing", "Run accessibility scan").')

    # autoplay media / motion
    autoplay = soup.find_all(["video", "audio"], autoplay=True)
    if autoplay:
        rep.fail(cat, "medium", f"{len(autoplay)} autoplaying media element(s)",
                 "Autoplay can distract users and ignores reduced motion settings.",
                 "Remove autoplay or pause it when prefers-reduced-motion is set; always provide pause controls.")
    css = " ".join(s.get_text() for s in soup.find_all("style"))
    if ("@keyframes" in css or "animation" in css) and "prefers-reduced-motion" not in css:
        rep.fail(cat, "low", "Animations without a reduced motion fallback",
                 "Inline CSS defines animations but never checks prefers-reduced-motion.",
                 "Wrap animations in @media (prefers-reduced-motion: no-preference) { ... }.")

    # skip link
    first_links = soup.find_all("a", href=True)[:5]
    if any(a["href"].startswith("#") and "skip" in a.get_text(" ", strip=True).lower() for a in first_links):
        rep.ok(cat, "Skip to content link present")
    else:
        rep.fail(cat, "low", "No skip to content link",
                 "Keyboard users must tab through the whole nav on every page.",
                 'Add <a href="#main" class="skip-link">Skip to content</a> as the first element.')


# ---------------------------------------------------------------- headings / SEO / AEO

def check_seo(soup, rep, base_url):
    cat = "SEO & AEO"

    title = soup.title.get_text(strip=True) if soup.title else ""
    if not title:
        rep.fail(cat, "high", "Missing <title>", "", "Add a unique, descriptive title (50 to 60 characters).")
    elif not 15 <= len(title) <= 65:
        rep.fail(cat, "low", f"Title length is {len(title)} characters", f'"{title}"',
                 "Aim for 15 to 65 characters so it isn't cut off in search results.")
    else:
        rep.ok(cat, "Title tag looks good")

    def meta(**kw):
        m = soup.find("meta", attrs=kw)
        return (m.get("content") or "").strip() if m else ""

    desc = meta(name="description")
    og_desc = meta(property="og:description")
    if not desc:
        rep.fail(cat, "medium", "Missing meta description", "", "Add a 120 to 160 character summary.")
    else:
        rep.ok(cat, "Meta description present")
    if not meta(property="og:title") or not meta(property="og:image"):
        rep.fail(cat, "low", "Incomplete Open Graph tags",
                 "Missing og:title and/or og:image, so shared links look plain on LinkedIn and Slack.",
                 "Add og:title, og:description and og:image.")
    if desc and og_desc and desc == og_desc:
        rep.fail(cat, "low", "Meta description and og:description are identical",
                 "Not wrong, but a missed chance to write social copy that invites a click.",
                 "Write a shorter, punchier og:description for social shares.")

    if not soup.find("link", rel=lambda v: v and "canonical" in v):
        rep.fail(cat, "low", "No canonical URL", "", 'Add <link rel="canonical" href="..."> to avoid duplicate content.')

    # headings
    hs = [(int(h.name[1]), h.get_text(" ", strip=True)) for h in soup.find_all(re.compile(r"^h[1-6]$"))]
    h1s = [t for lvl, t in hs if lvl == 1]
    if len(h1s) != 1:
        rep.fail(cat, "medium", f"Page has {len(h1s)} <h1> tags",
                 "; ".join(h1s[:3]) if h1s else "No main heading found.",
                 "Use exactly one <h1> that states what the page is about.")
    else:
        rep.ok(cat, "Exactly one <h1>")
    if hs and hs[0][0] != 1 and h1s:
        rep.fail(cat, "low", "A heading comes before the <h1>",
                 f'First heading is h{hs[0][0]} "{hs[0][1][:40]}", so screen readers announce it before the main heading.',
                 "Make the <h1> the first heading, or turn the earlier one into plain text or an aria-label.")
    long_hs = [t for _, t in hs if len(t) > 90]
    if long_hs:
        rep.fail(cat, "low", f"{len(long_hs)} heading(s) longer than 90 characters",
                 "e.g. " + "; ".join(f'"{t[:55]}..."' for t in long_hs[:2]),
                 "Keep only the title inside the heading tag; move taglines and descriptions into a <p> below it.")
    skips = [(a, b) for (a, _), (b, _) in zip(hs, hs[1:]) if b > a + 1]
    if skips:
        rep.fail(cat, "low", "Heading levels skip",
                 "e.g. " + ", ".join(f"h{a} to h{b}" for a, b in skips[:3]),
                 "Go down one level at a time so screen readers and crawlers see a clean outline.")
    glued = [t for _, t in hs if re.match(r"^\d+[A-Za-z]", t)]
    if glued:
        rep.fail(cat, "low", "Headings with numbers glued to the text",
                 "e.g. " + ", ".join(f'"{t[:40]}"' for t in glued[:3]),
                 "Put list numbers in CSS (::before) or a separate span with aria-hidden so the heading reads cleanly.")

    # structured data
    blocks = soup.find_all("script", type="application/ld+json")
    types, broken = [], 0
    for b in blocks:
        try:
            data = json.loads(b.string or "")
            items = data if isinstance(data, list) else data.get("@graph", [data])
            for it in items:
                t = it.get("@type")
                types.extend(t if isinstance(t, list) else [t])
        except Exception:
            broken += 1
    if broken:
        rep.fail(cat, "high", f"{broken} JSON-LD block(s) fail to parse", "",
                 "Fix the JSON syntax; Google and AI answer engines ignore broken schema.")
    if not types:
        rep.fail(cat, "medium", "No JSON-LD structured data", "",
                 "Add Organization and WebSite schema at minimum; it's what AI answer engines read.")
    else:
        rep.ok(cat, "Structured data found: " + ", ".join(sorted({str(t) for t in types if t})))
        has_faq_markup = "FAQPage" in types
        faq_heading = any("faq" in t.lower() or "frequently asked" in t.lower() for _, t in hs)
        if faq_heading and not has_faq_markup:
            rep.fail(cat, "low", "FAQ section without FAQPage schema", "",
                     "Add FAQPage JSON-LD so the answers can show in Google and AI results.")

    # FAQ with no answers: a question heading/summary followed by nothing
    empty_q = []
    seen_q = set()
    for q in soup.find_all(["summary", "h3", "h4", "dt", "button"]):
        text = q.get_text(" ", strip=True)
        if not text.endswith("?") or text in seen_q:
            continue
        seen_q.add(text)
        # accordion pattern: the toggle button points at the answer with aria-controls
        toggle = q if q.get("aria-controls") else q.find(attrs={"aria-controls": True})
        if toggle is not None:
            target = soup.find(id=toggle["aria-controls"])
            if target is not None and len(target.get_text(" ", strip=True)) >= 10:
                continue
        sib = q.find_next_sibling()
        container = q.parent if q.name == "summary" else None
        answer = ""
        if container is not None:
            answer = container.get_text(" ", strip=True).replace(text, "", 1).strip()
        elif sib is not None and not re.match(r"^h[1-6]$|^dt$|^summary$", sib.name or ""):
            answer = sib.get_text(" ", strip=True)
        if len(answer) < 10:
            empty_q.append(text)
    if empty_q:
        rep.fail(cat, "high", f"{len(empty_q)} FAQ question(s) with no answer in the HTML",
                 "; ".join(f'"{q}"' for q in empty_q[:4]),
                 "Put the answers in the page HTML (not only loaded on click), so visitors, Google and AI engines can read them.")

    # llms.txt and robots.txt
    if base_url:
        root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
        for path, sev, why in [("/robots.txt", "low", "tells crawlers what to index"),
                               ("/sitemap.xml", "low", "helps search engines find every page"),
                               ("/llms.txt", "low", "gives AI assistants a clean summary of the site")]:
            try:
                r = requests.get(root + path, headers={"User-Agent": UA}, timeout=TIMEOUT)
                if r.status_code == 200 and r.text.strip() and "<html" not in r.text[:200].lower():
                    rep.ok(cat, f"{path} found")
                else:
                    rep.fail(cat, sev, f"{path} missing (HTTP {r.status_code})", f"This file {why}.",
                             f"Publish {path} at the site root.")
            except requests.RequestException as e:
                rep.fail(cat, "low", f"Could not fetch {path}", str(e)[:80], "Check the server.")


# ---------------------------------------------------------------- links

def check_links(soup, rep, base_url):
    cat = "Links"
    anchors = [a for a in soup.find_all("a", href=True)]
    dead = [a for a in anchors if a["href"].strip() in {"#", "javascript:void(0)", "javascript:;"}]
    if dead:
        rep.fail(cat, "medium", f"{len(dead)} link(s) that go nowhere",
                 "Examples: " + ", ".join(f'"{a.get_text(" ", strip=True)[:30]}"' for a in dead[:4]),
                 "Point each link at a real page or turn it into a button.")
    blank = [a for a in anchors if a.get("target") == "_blank" and "noopener" not in (a.get("rel") or [])]
    if blank:
        rep.fail(cat, "low", f"{len(blank)} new-tab link(s) without rel=noopener", "",
                 'Add rel="noopener noreferrer" to target="_blank" links.')

    if not base_url:
        return
    # check internal links for broken pages (cap to keep it fast)
    seen, broken = set(), []
    host = urlparse(base_url).netloc
    for a in anchors:
        href = urljoin(base_url, a["href"]).split("#")[0]
        if urlparse(href).netloc != host or href in seen or not href.startswith("http"):
            continue
        seen.add(href)
        if len(seen) > 40:
            break
        try:
            r = requests.head(href, headers={"User-Agent": UA}, timeout=TIMEOUT, allow_redirects=True)
            if r.status_code == 405:
                r = requests.get(href, headers={"User-Agent": UA}, timeout=TIMEOUT)
            if r.status_code >= 400:
                broken.append(f"{href} ({r.status_code})")
        except requests.RequestException:
            broken.append(f"{href} (no response)")
    if broken:
        rep.fail(cat, "high", f"{len(broken)} broken internal link(s)", "; ".join(broken[:5]),
                 "Fix or redirect these URLs.")
    else:
        rep.ok(cat, f"Checked {len(seen)} internal links, none broken")


# ---------------------------------------------------------------- security

def check_security(soup, rep, headers, final_url):
    cat = "Security"
    if headers is None:
        return
    if final_url and not final_url.startswith("https://"):
        rep.fail(cat, "high", "Site not served over HTTPS", final_url, "Redirect all traffic to HTTPS.")
    for h, (sev, why) in SECURITY_HEADERS.items():
        if h in headers:
            rep.ok(cat, f"{h} set")
        else:
            rep.fail(cat, sev, f"Missing {h} header", why, f"Add the {h} header at the CDN or server.")
    csp = headers.get("content-security-policy", "")
    script_src = re.search(r"script-src([^;]*)", csp)
    if script_src:
        risky_cdns = [c for c in ("cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "raw.githubusercontent.com")
                      if c in script_src.group(1)]
        if risky_cdns:
            rep.fail(cat, "medium", "CSP allows scripts from public package CDNs",
                     "script-src trusts " + ", ".join(risky_cdns) + ". Anyone can publish a package there, so an attacker "
                     "who finds an injection point can load their own script and the CSP will allow it.",
                     "Pin exact file paths (e.g. https://cdn.jsdelivr.net/npm/lib@1.2.3/dist/lib.min.js), "
                     "use the existing nonce for those scripts, or self host them.")
        if "'unsafe-inline'" in script_src.group(1) and "nonce-" not in script_src.group(1):
            rep.fail(cat, "high", "CSP allows inline scripts", "'unsafe-inline' in script-src cancels most XSS protection.",
                     "Use nonces or hashes instead of 'unsafe-inline'.")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        rep.fail(cat, "medium", "No clickjacking protection", CLICKJACK_NOTE,
                 "Add X-Frame-Options: DENY or CSP frame-ancestors 'self'.")
    for h in ("server", "x-powered-by"):
        v = headers.get(h, "")
        if re.search(r"\d", v):
            rep.fail(cat, "low", f"{h} header leaks a version ({v})", "Attackers use versions to pick exploits.",
                     f"Hide the version in the {h} header.")
    # mixed content
    if final_url and final_url.startswith("https://"):
        mixed = [t.get("src") or t.get("href") for t in soup.find_all(["script", "img", "iframe", "link"])
                 if (t.get("src") or t.get("href") or "").startswith("http://")]
        if mixed:
            rep.fail(cat, "high", f"{len(mixed)} insecure http:// resource(s) on an https page",
                     ", ".join(mixed[:3]), "Load every resource over https.")
    # third party scripts without SRI
    host = urlparse(final_url or "").netloc
    no_sri = [s["src"] for s in soup.find_all("script", src=True)
              if urlparse(s["src"]).netloc not in ("", host) and not s.get("integrity")]
    if no_sri:
        rep.fail(cat, "low", f"{len(no_sri)} third party script(s) without Subresource Integrity",
                 ", ".join(urlparse(u).netloc for u in no_sri[:4]),
                 "Add integrity= hashes where the script version is pinned, or self host it.")


# ---------------------------------------------------------------- output

def print_text(rep):
    order = {"high": 0, "medium": 1, "low": 2}
    print(f"\nsitecheck report for {rep.target}\n" + "=" * 60)
    for cat, score in rep.scores().items():
        print(f"  {cat:<15} {score:>3}/100")
    for cat in sorted({f['category'] for f in rep.findings}):
        print(f"\n## {cat}")
        for f in sorted((f for f in rep.findings if f["category"] == cat), key=lambda f: order[f["severity"]]):
            print(f"  [{f['severity'].upper():<6}] {f['title']}")
            if f["detail"]:
                print(f"           {f['detail']}")
            print(f"           Fix: {f['fix']}")
    if rep.passes:
        print("\n## Passed")
        for p in rep.passes:
            print(f"  [OK] {p['category']}: {p['title']}")
    print()


def to_markdown(rep):
    lines = [f"# Site audit: {rep.target}", "", "| Area | Score |", "|---|---|"]
    lines += [f"| {c} | {s}/100 |" for c, s in rep.scores().items()]
    order = {"high": 0, "medium": 1, "low": 2}
    for cat in sorted({f['category'] for f in rep.findings}):
        lines += ["", f"## {cat}", ""]
        for f in sorted((f for f in rep.findings if f["category"] == cat), key=lambda f: order[f["severity"]]):
            lines.append(f"- **{f['severity'].upper()}: {f['title']}**" + (f". {f['detail']}" if f["detail"] else ""))
            lines.append(f"  - Fix: {f['fix']}")
    if rep.passes:
        lines += ["", "## Passed", ""] + [f"- {p['category']}: {p['title']}" for p in rep.passes]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Audit a web page for accessibility, SEO/AEO and security basics.")
    ap.add_argument("target", help="URL (https://...) or path to a local HTML file")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--md", metavar="FILE", help="also write a Markdown report to FILE")
    args = ap.parse_args()

    try:
        html, headers, final_url = load_target(args.target)
    except Exception as e:
        sys.exit(f"Could not load {args.target}: {e}")

    soup = BeautifulSoup(html, "html.parser")
    rep = Report(final_url or args.target)
    check_accessibility(soup, rep)
    check_seo(soup, rep, final_url)
    check_links(soup, rep, final_url)
    check_security(soup, rep, headers, final_url)

    if args.json:
        print(json.dumps(dict(target=rep.target, scores=rep.scores(), findings=rep.findings, passed=rep.passes), indent=2))
    else:
        print_text(rep)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(rep))
        print(f"Markdown report written to {args.md}")
    high = sum(1 for f in rep.findings if f["severity"] == "high")
    sys.exit(1 if high else 0)


if __name__ == "__main__":
    main()
