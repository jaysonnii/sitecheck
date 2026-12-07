# sitecheck

A single file Python tool that audits a web page for **accessibility**, **SEO / AEO** (answer engine optimization) and **security basics**, then gives a plain English fix for every issue.

Built for small business websites, where one missed form label or one missing security header costs customers or trust.

## What it checks

| Area | Checks |
|---|---|
| Accessibility | page language, image alt text, form fields that rely only on placeholders, links and buttons with no accessible name, vague link text, autoplaying media, animations with no reduced motion fallback, skip link |
| SEO & AEO | title, meta description, Open Graph tags, canonical URL, one `<h1>`, headings placed before the `<h1>`, overly long headings, skipped heading levels, numbers glued to headings, JSON-LD structured data, FAQ questions with no answers (understands accordions that use `aria-controls`), FAQ without FAQPage schema, `robots.txt`, `sitemap.xml`, `llms.txt` |
| Links | dead `#` links, new tab links without `noopener`, broken internal links (up to 40) |
| Security | HTTPS, HSTS, CSP, CSP weaknesses (`unsafe-inline` scripts, trusting public package CDNs like unpkg and jsDelivr), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, clickjacking protection, version leaks in `Server` / `X-Powered-By`, mixed content, third party scripts without Subresource Integrity |

## Example

```
$ python sitecheck.py https://example.com

  Accessibility    98/100
  Links            98/100
  SEO & AEO        94/100
  Security         95/100

## Security
  [MEDIUM] CSP allows scripts from public package CDNs
           script-src trusts cdn.jsdelivr.net, unpkg.com. Anyone can publish a package there...
           Fix: Pin exact file paths, use the existing nonce for those scripts, or self host them.
```

Each area gets a 0 to 100 score (high = minus 10, medium = minus 5, low = minus 2).

## Install

```bash
pip install requests beautifulsoup4
```

## Use

```bash
python sitecheck.py https://example.com                  # live site
python sitecheck.py https://example.com --md report.md   # also save a Markdown report
python sitecheck.py https://example.com --json           # JSON for pipelines
python sitecheck.py page.html                            # local file (skips header and link checks)
```

The exit code is `1` when any high severity issue is found, so it can fail a CI build.

## Limits

It reads the HTML the server sends. Content that only appears after JavaScript runs (single page apps) won't be seen; a headless browser version (Playwright) is the next step. It checks the basics, so it's no substitute for a full WCAG audit or a penetration test.
