# Website SEO Audit & Accessibility Checker

The Website SEO Audit & Accessibility Checker (a technical SEO audit and site audit tool for a single page) takes a page URL or pasted HTML and returns a prioritized list of SEO, accessibility, performance and security issues, each with a plain-English fix and a 0-100 page score. One call audits one page and costs US$0.01.

## What does this website SEO audit do?

Give it a public URL (it fetches the page) or paste the HTML. It runs about 40 deterministic rule checks and returns one row per issue, most serious first. If nothing is wrong it returns one row with `ruleId: no-issues`.

| Category | Example checks |
|---|---|
| SEO | missing or too long/short title, meta description, missing h1, multiple h1, canonical, viewport, robots noindex, Open Graph title |
| Accessibility | html lang, image alt, form labels, button and link names, heading order, duplicate ids, zoom disabled, iframe titles, positive tabindex |
| Performance | render-blocking scripts in head, images without width/height, too many scripts, large HTML, slow response, no compression |
| Security | no HTTPS, mixed content, password over HTTP, insecure form action, target=_blank without noopener, missing HSTS / CSP / nosniff / clickjacking / Referrer-Policy headers |

Response-header checks and timing checks only run when the page is fetched from the URL (not when you paste HTML).

## Input

```json
{
  "url": "https://example.com/",
  "html": "",
  "category": "all",
  "minSeverity": "low"
}
```

- `url`: public http/https address, max 2000 characters.
- `html`: raw HTML, max 2,000,000 characters. If provided, nothing is fetched and `url` is only used as the page address for HTTPS and mixed-content checks.
- `category`: `all`, `seo`, `accessibility`, `performance` or `security`.
- `minSeverity`: `low` (everything), `medium` or `high`.

## Output

```json
{
  "status": "ok",
  "url": "https://example.com/",
  "category": "seo",
  "ruleId": "title-missing",
  "severity": "high",
  "priority": 1,
  "message": "The page has no <title> text.",
  "fix": "Add a unique, descriptive <title> of 10-60 characters.",
  "occurrences": 1,
  "example": null,
  "pageScore": 72
}
```

`status` is `ok` when the audit ran. Other values: `invalid_input` (for example a private or local address), `not_found`, `blocked` (the site refused automated access), `http_error`, `not_html`, `fetch_failed`. `pageScore` is 100 minus 10 per high, 4 per medium and 1 per low issue (minimum 0), always computed on all issues, even when you filter the rows.

## Pricing

US$0.01 per page audited (one call = one page).

## For AI agents (MCP)

Call this Actor through Apify's MCP server with this input. Each call audits one page and costs US$0.01. Check `status` on every row; `ruleId: no-issues` means the audit ran and found nothing.

```json
{"url": "https://example.com/", "category": "all", "minSeverity": "medium"}
```

## Limits

- One page per call; it does not crawl a whole site and does not run JavaScript, so content rendered only in the browser is not seen. Paste rendered HTML for single-page apps.
- Fetch timeout 15 seconds, up to 5 redirects, first 2 MB of HTML.
- Private, local and reserved addresses are refused. If a site blocks automated access (HTTP 401/403/429) the Actor reports `blocked` and does not try to get around it.
- The checks are rule-based heuristics, not a full WCAG or penetration audit. Use them as a prioritized starting list.

## Credits

Built with Beautiful Soup 4 (MIT License) for HTML parsing and Requests (Apache-2.0 License) for fetching pages. The rules are original to this Actor.


---
**Hosted version:** [Apify Store](https://apify.com/chun_yung_lo/website-seo-audit-accessibility-checker) · **Docs:** [https://chunyunglo.github.io/afw-tools/website-seo-audit-accessibility-checker/](https://chunyunglo.github.io/afw-tools/website-seo-audit-accessibility-checker/)
