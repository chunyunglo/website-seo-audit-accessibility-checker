import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

MAX_HTML_CHARS = 2000000
MAX_BYTES = 2000000
TIMEOUT = 15
MAX_REDIRECTS = 5
USER_AGENT = 'Mozilla/5.0 (compatible; SiteAuditBot/1.0)'
SEVERITY_RANK = {'high': 0, 'medium': 1, 'low': 2}
SCORE_PENALTY = {'high': 10, 'medium': 4, 'low': 1}
CATEGORIES = ('all', 'seo', 'accessibility', 'performance', 'security')
SKIP_INPUT_TYPES = {'hidden', 'submit', 'button', 'reset', 'image'}


def _row(status, url, **fields):
    row = {'status': status, 'url': url, 'category': None, 'ruleId': None, 'severity': None,
           'priority': None, 'message': None, 'fix': None, 'occurrences': None,
           'example': None, 'pageScore': None}
    row.update(fields)
    return row


def _meta(soup, attr, name):
    for m in soup.find_all('meta'):
        if (m.get(attr) or '').strip().lower() == name:
            return (m.get('content') or '').strip()
    return None


def _has_rel(soup, name):
    for tag in soup.find_all('link'):
        rel = tag.get('rel') or []
        if isinstance(rel, str):
            rel = rel.split()
        if name in [r.lower() for r in rel] and tag.get('href'):
            return True
    return False


def _snippet(tag):
    return str(tag)[:120]


def _public_check(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return 'dns'
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split('%')[0])
        except ValueError:
            return 'private'
        if not ip.is_global:
            return 'private'
    return 'ok'


def _fetch(url):
    current = url
    started = time.monotonic()
    resp = None
    for _ in range(MAX_REDIRECTS + 1):
        host = urlparse(current).hostname
        if not host:
            return _row('invalid_input', current, message='The URL has no host name.')
        check = _public_check(host)
        if check == 'private':
            return _row('invalid_input', current, message='The URL points to a private, local or reserved address, which is not allowed.')
        if check == 'dns':
            return _row('not_found', current, message='The host name could not be resolved.')
        try:
            resp = requests.get(current, headers={'User-Agent': USER_AGENT, 'Accept': 'text/html,application/xhtml+xml'},
                                timeout=TIMEOUT, allow_redirects=False, stream=True)
        except requests.RequestException as exc:
            return _row('fetch_failed', current, message='Request failed: ' + type(exc).__name__)
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get('Location'):
            nxt = urljoin(current, resp.headers['Location'])
            resp.close()
            resp = None
            if urlparse(nxt).scheme not in ('http', 'https'):
                return _row('fetch_failed', current, message='Redirect to an unsupported URL scheme.')
            current = nxt
            continue
        break
    if resp is None:
        return _row('fetch_failed', current, message='Too many redirects.')
    try:
        elapsed = time.monotonic() - started
        code = resp.status_code
        if code in (404, 410):
            return _row('not_found', current, message='The page returned HTTP ' + str(code) + '.')
        if code in (401, 403, 429):
            return _row('blocked', current, message='The site refused automated access (HTTP ' + str(code) + '). No attempt is made to work around this; paste the HTML instead.')
        if code >= 400:
            return _row('http_error', current, message='The page returned HTTP ' + str(code) + '.')
        ctype = resp.headers.get('Content-Type', '')
        if ctype and 'html' not in ctype.lower():
            return _row('not_html', current, message='The URL did not return an HTML page (' + ctype[:60] + ').')
        body = resp.raw.read(MAX_BYTES + 1, decode_content=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}
    except requests.RequestException as exc:
        return _row('fetch_failed', current, message='Request failed: ' + type(exc).__name__)
    finally:
        resp.close()
    m = re.search(r'charset=([A-Za-z0-9_-]+)', ctype, re.I)
    enc = m.group(1) if m else 'utf-8'
    try:
        text = body[:MAX_BYTES].decode(enc, errors='replace')
    except LookupError:
        text = body[:MAX_BYTES].decode('utf-8', errors='replace')
    return text, headers, elapsed, current


def _analyze(html, page_url, headers, elapsed):
    soup = BeautifulSoup(html, 'html.parser')
    page_url = page_url or ''
    out = []

    def add(category, rule, severity, message, fix, occurrences=1, example=None):
        out.append({'category': category, 'ruleId': rule, 'severity': severity, 'message': message,
                    'fix': fix, 'occurrences': occurrences, 'example': example})

    # ---- SEO ----
    title_tag = soup.find('title')
    title = title_tag.get_text(strip=True) if title_tag else ''
    if not title:
        add('seo', 'title-missing', 'high', 'The page has no <title> text.', 'Add a unique, descriptive <title> of 10-60 characters.')
    elif len(title) > 60:
        add('seo', 'title-too-long', 'low', 'The title is ' + str(len(title)) + ' characters; search engines usually truncate after about 60.', 'Shorten the <title> to 60 characters or fewer.')
    elif len(title) < 10:
        add('seo', 'title-too-short', 'low', 'The title is only ' + str(len(title)) + ' characters.', 'Write a more descriptive <title> of 10-60 characters.')

    desc = _meta(soup, 'name', 'description')
    if not desc:
        add('seo', 'meta-description-missing', 'medium', 'The page has no meta description.', 'Add <meta name=description content=...> of 50-160 characters.')
    elif len(desc) > 160:
        add('seo', 'meta-description-too-long', 'low', 'The meta description is ' + str(len(desc)) + ' characters; it is likely to be truncated.', 'Shorten the meta description to 160 characters or fewer.')
    elif len(desc) < 50:
        add('seo', 'meta-description-too-short', 'low', 'The meta description is only ' + str(len(desc)) + ' characters.', 'Expand the meta description to 50-160 characters.')

    h1s = soup.find_all('h1')
    if not h1s:
        add('seo', 'h1-missing', 'medium', 'The page has no <h1> heading.', 'Add exactly one <h1> that describes the page topic.')
    elif len(h1s) > 1:
        add('seo', 'h1-multiple', 'low', 'The page has ' + str(len(h1s)) + ' <h1> headings.', 'Use a single <h1> and <h2>-<h6> for sub-sections.', len(h1s), _snippet(h1s[1]))

    if not _has_rel(soup, 'canonical'):
        add('seo', 'canonical-missing', 'low', 'The page has no canonical link.', 'Add <link rel=canonical href=...> pointing to the preferred URL.')

    viewport = _meta(soup, 'name', 'viewport')
    if viewport is None:
        add('seo', 'viewport-missing', 'medium', 'The page has no viewport meta tag, so it is not mobile friendly.', 'Add <meta name=viewport content="width=device-width, initial-scale=1">.')

    robots = _meta(soup, 'name', 'robots')
    if robots and 'noindex' in robots.lower():
        add('seo', 'robots-noindex', 'high', 'The page tells search engines not to index it (robots: ' + robots[:60] + ').', 'Remove noindex from the robots meta tag if the page should appear in search results.')

    if not _meta(soup, 'property', 'og:title'):
        add('seo', 'og-title-missing', 'low', 'The page has no Open Graph title for social sharing previews.', 'Add <meta property=og:title content=...> (and og:description, og:image).')

    # ---- Accessibility ----
    html_tag = soup.find('html')
    if html_tag is None or not (html_tag.get('lang') or '').strip():
        add('accessibility', 'html-lang-missing', 'medium', 'The <html> element has no lang attribute.', 'Add a language code such as <html lang=en>.')

    imgs = soup.find_all('img')
    no_alt = [i for i in imgs if not i.has_attr('alt') and (i.get('role') or '').lower() not in ('presentation', 'none')]
    if no_alt:
        add('accessibility', 'img-alt-missing', 'high', str(len(no_alt)) + ' image(s) have no alt attribute.', 'Add a descriptive alt text, or alt="" for purely decorative images.', len(no_alt), _snippet(no_alt[0]))

    labels_for = set(l.get('for') for l in soup.find_all('label') if l.get('for'))
    unlabeled = []
    for el in soup.find_all(['input', 'select', 'textarea']):
        if el.name == 'input' and (el.get('type') or 'text').lower() in SKIP_INPUT_TYPES:
            continue
        if el.get('aria-label') or el.get('aria-labelledby') or el.get('title'):
            continue
        if el.get('id') and el.get('id') in labels_for:
            continue
        if el.find_parent('label') is not None:
            continue
        unlabeled.append(el)
    if unlabeled:
        add('accessibility', 'input-label-missing', 'high', str(len(unlabeled)) + ' form field(s) have no accessible label.', 'Associate each field with a <label for=id>, or add aria-label.', len(unlabeled), _snippet(unlabeled[0]))

    nameless_buttons = []
    for b in soup.find_all('button'):
        child_alt = any((i.get('alt') or '').strip() for i in b.find_all('img'))
        if not (b.get_text(strip=True) or b.get('aria-label') or b.get('aria-labelledby') or b.get('title') or child_alt):
            nameless_buttons.append(b)
    if nameless_buttons:
        add('accessibility', 'button-name-missing', 'high', str(len(nameless_buttons)) + ' button(s) have no accessible name.', 'Give each button visible text or an aria-label.', len(nameless_buttons), _snippet(nameless_buttons[0]))

    nameless_links = []
    for a in soup.find_all('a', href=True):
        child_alt = any((i.get('alt') or '').strip() for i in a.find_all('img'))
        if not (a.get_text(strip=True) or a.get('aria-label') or a.get('aria-labelledby') or a.get('title') or child_alt):
            nameless_links.append(a)
    if nameless_links:
        add('accessibility', 'link-name-missing', 'high', str(len(nameless_links)) + ' link(s) have no discernible text.', 'Give each link descriptive text or an aria-label.', len(nameless_links), _snippet(nameless_links[0]))

    skips = 0
    prev = 0
    first_skip = None
    for h in soup.find_all(re.compile(r'^h[1-6]$')):
        level = int(h.name[1])
        if prev and level > prev + 1:
            skips += 1
            if first_skip is None:
                first_skip = h
        prev = level
    if skips:
        add('accessibility', 'heading-order-skipped', 'medium', 'Heading levels are skipped ' + str(skips) + ' time(s) (for example h1 followed by h3).', 'Keep heading levels sequential without gaps.', skips, _snippet(first_skip))

    seen = {}
    for el in soup.find_all(id=True):
        seen[el.get('id')] = seen.get(el.get('id'), 0) + 1
    dupes = [k for k, v in seen.items() if v > 1]
    if dupes:
        add('accessibility', 'duplicate-id', 'medium', str(len(dupes)) + ' id value(s) are used more than once (for example ' + str(dupes[0])[:40] + ').', 'Make every id unique within the page.', len(dupes))

    if viewport:
        low = viewport.lower().replace(' ', '')
        ms = re.search(r'maximum-scale=([0-9.]+)', low)
        try:
            max_scale = float(ms.group(1)) if ms else None
        except ValueError:
            max_scale = None
        if 'user-scalable=no' in low or 'user-scalable=0' in low or (max_scale is not None and max_scale < 2):
            add('accessibility', 'viewport-zoom-disabled', 'medium', 'The viewport meta tag prevents users from zooming.', 'Remove user-scalable=no and any maximum-scale below 2.')

    frames = [f for f in soup.find_all('iframe') if not (f.get('title') or f.get('aria-label'))]
    if frames:
        add('accessibility', 'iframe-title-missing', 'medium', str(len(frames)) + ' iframe(s) have no title.', 'Add a title attribute describing each iframe.', len(frames), _snippet(frames[0]))

    pos_tab = []
    for el in soup.find_all(tabindex=True):
        try:
            if int(str(el.get('tabindex')).strip()) > 0:
                pos_tab.append(el)
        except ValueError:
            pass
    if pos_tab:
        add('accessibility', 'tabindex-positive', 'low', str(len(pos_tab)) + ' element(s) use a positive tabindex, which breaks natural keyboard order.', 'Use tabindex=0 or -1 and fix the DOM order instead.', len(pos_tab), _snippet(pos_tab[0]))

    # ---- Performance ----
    size = len(html.encode('utf-8', errors='replace'))
    if size > 500000:
        add('performance', 'html-too-large', 'medium', 'The HTML document is ' + str(size // 1000) + ' KB.', 'Reduce inline scripts, styles and markup; keep HTML under 500 KB.')
    head = soup.find('head')
    if head is not None:
        blocking = [s for s in head.find_all('script', src=True)
                    if not s.has_attr('async') and not s.has_attr('defer') and (s.get('type') or '').lower() != 'module']
        if blocking:
            add('performance', 'render-blocking-script', 'medium', str(len(blocking)) + ' script(s) in <head> block rendering.', 'Add defer or async to scripts, or move them to the end of <body>.', len(blocking), _snippet(blocking[0]))
    no_dims = [i for i in imgs if not (i.get('width') and i.get('height'))]
    if no_dims:
        add('performance', 'img-dimensions-missing', 'low', str(len(no_dims)) + ' image(s) lack width and height, which causes layout shift.', 'Set width and height attributes on every image.', len(no_dims), _snippet(no_dims[0]))
    script_count = len(soup.find_all('script', src=True))
    if script_count > 30:
        add('performance', 'too-many-scripts', 'low', 'The page loads ' + str(script_count) + ' external scripts.', 'Bundle or remove scripts that are not needed.', script_count)

    # ---- Security ----
    is_https = page_url.lower().startswith('https://')
    is_http = page_url.lower().startswith('http://')
    if is_http:
        add('security', 'no-https', 'high', 'The page is served over plain HTTP.', 'Serve the site over HTTPS and redirect HTTP to HTTPS.')
    if is_https:
        insecure = []
        for tag in soup.find_all(['script', 'img', 'iframe', 'audio', 'video', 'source']):
            if (tag.get('src') or '').strip().lower().startswith('http://'):
                insecure.append(tag)
        for tag in soup.find_all('link'):
            rel = tag.get('rel') or []
            if 'stylesheet' in [r.lower() for r in rel] and (tag.get('href') or '').strip().lower().startswith('http://'):
                insecure.append(tag)
        if insecure:
            add('security', 'mixed-content', 'high', str(len(insecure)) + ' resource(s) are loaded over HTTP on an HTTPS page.', 'Load every resource over HTTPS.', len(insecure), _snippet(insecure[0]))
    if is_http and soup.find('input', attrs={'type': 'password'}):
        add('security', 'password-over-http', 'high', 'A password field is on a page served over plain HTTP.', 'Serve pages with login forms over HTTPS only.')
    bad_forms = [f for f in soup.find_all('form') if (f.get('action') or '').strip().lower().startswith('http://')]
    if bad_forms:
        add('security', 'form-insecure-action', 'medium', str(len(bad_forms)) + ' form(s) submit data to an HTTP address.', 'Use an https:// form action.', len(bad_forms), _snippet(bad_forms[0]))
    blank = []
    for a in soup.find_all('a', target=True):
        if (a.get('target') or '').lower() == '_blank':
            rel = a.get('rel') or []
            if isinstance(rel, str):
                rel = rel.split()
            rel = [r.lower() for r in rel]
            if 'noopener' not in rel and 'noreferrer' not in rel:
                blank.append(a)
    if blank:
        add('security', 'target-blank-noopener', 'low', str(len(blank)) + ' link(s) open a new tab without rel=noopener.', 'Add rel="noopener noreferrer" to links with target=_blank.', len(blank), _snippet(blank[0]))

    if headers is not None:
        csp = headers.get('content-security-policy', '')
        if is_https and 'strict-transport-security' not in headers:
            add('security', 'hsts-missing', 'medium', 'The Strict-Transport-Security header is missing.', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.')
        if not csp:
            add('security', 'csp-missing', 'medium', 'The Content-Security-Policy header is missing.', 'Define a Content-Security-Policy to limit where scripts and resources can load from.')
        if 'nosniff' not in headers.get('x-content-type-options', '').lower():
            add('security', 'nosniff-missing', 'low', 'The X-Content-Type-Options: nosniff header is missing.', 'Send X-Content-Type-Options: nosniff.')
        if 'x-frame-options' not in headers and 'frame-ancestors' not in csp.lower():
            add('security', 'clickjacking-protection-missing', 'medium', 'Neither X-Frame-Options nor CSP frame-ancestors is set.', 'Send X-Frame-Options: DENY or a CSP frame-ancestors directive.')
        if 'referrer-policy' not in headers:
            add('security', 'referrer-policy-missing', 'low', 'The Referrer-Policy header is missing.', 'Send Referrer-Policy: strict-origin-when-cross-origin.')
        if elapsed is not None and elapsed > 2.0:
            add('performance', 'slow-response', 'medium', 'The server took ' + str(round(elapsed, 1)) + ' seconds to respond.', 'Improve server response time with caching or a faster backend.')
        if 'content-encoding' not in headers and size > 10000:
            add('performance', 'no-compression', 'low', 'The HTML was served without gzip or brotli compression.', 'Enable gzip or brotli compression on the server.')
    return out


def _opt_str(data, key):
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError('"' + key + '" must be a string')
    value = value.strip()
    return value or None


def run(data: dict) -> list[dict]:
    url = _opt_str(data, 'url')
    html = _opt_str(data, 'html')
    category = data.get('category', 'all')
    min_sev = data.get('minSeverity', 'low')
    if category is None:
        category = 'all'
    if min_sev is None:
        min_sev = 'low'
    if category not in CATEGORIES:
        raise ValueError('"category" must be one of: ' + ', '.join(CATEGORIES))
    if min_sev not in SEVERITY_RANK:
        raise ValueError('"minSeverity" must be low, medium or high')
    if url is None and html is None:
        raise ValueError('Provide "url" (a page to fetch) or "html" (the page source)')
    if url is not None:
        if len(url) > 2000:
            raise ValueError('"url" is longer than 2000 characters')
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            raise ValueError('"url" must be a full http:// or https:// address')
    if html is not None and len(html) > MAX_HTML_CHARS:
        raise ValueError('"html" is longer than ' + str(MAX_HTML_CHARS) + ' characters')

    headers = None
    elapsed = None
    shown_url = url
    if html is None:
        result = _fetch(url)
        if isinstance(result, dict):
            return [result]
        html, headers, elapsed, shown_url = result

    issues = _analyze(html, shown_url, headers, elapsed)
    score = max(0, 100 - sum(SCORE_PENALTY[i['severity']] for i in issues))
    limit = SEVERITY_RANK[min_sev]
    chosen = [i for i in issues
              if (category == 'all' or i['category'] == category) and SEVERITY_RANK[i['severity']] <= limit]
    chosen.sort(key=lambda i: (SEVERITY_RANK[i['severity']], i['category'], i['ruleId']))
    if not chosen:
        return [_row('ok', shown_url, ruleId='no-issues', severity='info',
                     message='No issues found in the selected checks.', pageScore=score)]
    rows = []
    for n, issue in enumerate(chosen, start=1):
        rows.append(_row('ok', shown_url, priority=n, pageScore=score, **issue))
    return rows
