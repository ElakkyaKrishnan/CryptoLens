from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

from ..guard import UnsafeTargetError, validate_url

USER_AGENT = 'CryptoLens/0.1 (educational security scanner)'
TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_BODY = 200000
REDIRECT_CODES = (301, 302, 303, 307, 308)

SECURITY_HEADERS = [
    'strict-transport-security',
    'content-security-policy',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
    'permissions-policy',
    'cross-origin-opener-policy',
    'cross-origin-resource-policy',
    'cross-origin-embedder-policy',
]
INFO_HEADERS = ['server', 'x-powered-by', 'x-generator', 'x-aspnet-version', 'via']

# Clues that suggest a CDN or WAF. Finding none does not prove there is none.
SIGNATURES = [
    {'name': 'Cloudflare', 'kind': 'CDN/WAF', 'headers': ['cf-ray'],
     'server': 'cloudflare', 'cookies': ['__cf_bm', 'cf_clearance']},
    {'name': 'Amazon CloudFront', 'kind': 'CDN', 'headers': ['x-amz-cf-id'],
     'via': 'cloudfront'},
    {'name': 'Akamai', 'kind': 'CDN/WAF',
     'headers': ['akamai-grn', 'x-akamai-transformed'], 'server': 'akamaighost'},
    {'name': 'Fastly', 'kind': 'CDN',
     'headers': ['x-fastly-request-id', 'fastly-debug-digest']},
    {'name': 'Imperva / Incapsula', 'kind': 'WAF', 'headers': ['x-iinfo'],
     'cookies': ['incap_ses_', 'visid_incap_']},
    {'name': 'Sucuri', 'kind': 'WAF', 'headers': ['x-sucuri-id']},
    {'name': 'Azure Front Door', 'kind': 'CDN/WAF', 'headers': ['x-azure-ref']},
]


class HTTPScanError(Exception):
    # Raised when the site cannot be fetched at all
    pass


class _GeneratorParser(HTMLParser):
    # Finds the meta generator tag that CMSs such as WordPress add to pages
    def __init__(self):
        super().__init__()
        self.generator = None

    def handle_starttag(self, tag, attrs):
        if tag == 'meta':
            values = dict(attrs)
            if (values.get('name') or '').lower() == 'generator' and values.get('content'):
                self.generator = values['content'][:200]


def _clip(value, limit=4000):
    return value[:limit] if value else None


def parse_hsts(value):
    result = {'max_age': None, 'include_subdomains': False, 'preload': False}
    for part in value.split(';'):
        part = part.strip().lower()
        if part.startswith('max-age'):
            try:
                result['max_age'] = int(part.partition('=')[2].strip())
            except ValueError:
                pass
        elif part == 'includesubdomains':
            result['include_subdomains'] = True
        elif part == 'preload':
            result['preload'] = True
    return result


def parse_cookie(header):
    # Only the name and the flags are kept, never the value
    parts = [piece.strip() for piece in header.split(';')]
    attributes = {}
    for piece in parts[1:]:
        key, _, val = piece.partition('=')
        attributes[key.strip().lower()] = val.strip()
    return {
        'name': parts[0].split('=', 1)[0],
        'secure': 'secure' in attributes,
        'httponly': 'httponly' in attributes,
        'samesite': attributes.get('samesite'),
    }


def detect_protections(headers, cookie_names):
    server = headers.get('server', '').lower()
    via = headers.get('via', '').lower()
    found = []
    for sig in SIGNATURES:
        evidence = []
        for name in sig.get('headers', []):
            if name in headers:
                evidence.append('header ' + name)
        if sig.get('server') and sig['server'] in server:
            evidence.append('server header contains ' + sig['server'])
        if sig.get('via') and sig['via'] in via:
            evidence.append('via header contains ' + sig['via'])
        for prefix in sig.get('cookies', []):
            if any(name.lower().startswith(prefix) for name in cookie_names):
                evidence.append('cookie ' + prefix)
        if evidence:
            found.append({
                'provider': sig['name'],
                'kind': sig['kind'],
                'evidence': evidence,
                'confidence': 'medium',
            })
    return found


def _get(client, url):
    with client.stream('GET', url) as response:
        body = b''
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) >= MAX_BODY:
                break
        headers = response.headers
        return response.status_code, headers, headers.get_list('set-cookie'), body[:MAX_BODY]


def _follow(client, start_url):
    # Follows redirects by hand so the safety guard can check every hop
    chain = []
    url = start_url
    for _ in range(MAX_REDIRECTS + 1):
        try:
            validate_url(url)
        except UnsafeTargetError as exc:
            raise HTTPScanError('Redirect target refused by the safety guard: ' + str(exc)) from exc
        status, headers, set_cookies, body = _get(client, url)
        chain.append({'url': url, 'status': status})
        location = headers.get('location')
        if status in REDIRECT_CODES and location:
            url = urljoin(url, location)
            continue
        return chain, status, headers, set_cookies, body
    raise HTTPScanError('Too many redirects')


def _http_to_https(client, host):
    # Does plain HTTP lead to HTTPS?
    try:
        chain, status, _headers, _cookies, _body = _follow(client, 'http://' + host + '/')
    except (HTTPScanError, httpx.HTTPError) as exc:
        return {'result': None, 'detail': 'Port 80 gave no usable answer: ' + str(exc)[:200]}
    if chain[-1]['url'].startswith('https://'):
        return {'result': True, 'detail': 'Plain HTTP is redirected to HTTPS'}
    return {
        'result': False,
        'detail': f'Plain HTTP was answered with status {status} and stayed on HTTP',
    }


def scan_http(base_url, host):
    client = httpx.Client(
        follow_redirects=False,
        timeout=TIMEOUT,
        verify=False,
        headers={'User-Agent': USER_AGENT},
    )
    with client:
        try:
            chain, status, headers, set_cookies, body = _follow(client, base_url)
        except httpx.HTTPError as exc:
            raise HTTPScanError(f'Could not fetch {base_url}: {exc}') from exc
        plain_http = _http_to_https(client, host)

    lower = {key.lower(): value for key, value in headers.items()}
    cookies = [parse_cookie(header) for header in set_cookies]

    parser = _GeneratorParser()
    try:
        parser.feed(body.decode('utf-8', errors='ignore'))
    except Exception:
        pass

    hsts_value = lower.get('strict-transport-security')
    return {
        'final_url': chain[-1]['url'],
        'status': status,
        'redirect_chain': chain,
        'http_to_https': plain_http,
        'security_headers': {name: _clip(lower.get(name)) for name in SECURITY_HEADERS},
        'hsts': parse_hsts(hsts_value) if hsts_value else None,
        'info_headers': {name: lower[name][:300] for name in INFO_HEADERS if name in lower},
        'cookies': cookies,
        'protections': detect_protections(lower, [cookie['name'] for cookie in cookies]),
        'generator': parser.generator,
    }