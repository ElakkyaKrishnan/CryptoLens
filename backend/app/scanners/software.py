import os
import re
from datetime import date, datetime
from urllib.parse import quote

import httpx

from ..cache import cache_get, cache_set

USER_AGENT = 'CryptoLens/0.1 (educational security scanner)'
DAY = 24 * 3600
NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
EOL_URL = 'https://endoflife.date/api/v1/products/'

# product -> name used by endoflife.date
EOL_SLUGS = {
    'nginx': 'nginx',
    'apache': 'apache-http-server',
    'php': 'php',
    'openssl': 'openssl',
    'tomcat': 'tomcat',
    'wordpress': 'wordpress',
    'drupal': 'drupal',
}

# product -> vendor:product part of the CPE name used by the NVD
CPE_NAMES = {
    'nginx': 'f5:nginx',
    'apache': 'apache:http_server',
    'php': 'php:php',
    'openssl': 'openssl:openssl',
    'tomcat': 'apache:tomcat',
    'wordpress': 'wordpress:wordpress',
    'drupal': 'drupal:drupal',
}

HEADER_PATTERNS = [
    ('nginx', re.compile(r'nginx/([0-9][0-9a-z.]*)', re.I)),
    ('apache', re.compile(r'apache/([0-9][0-9.]*)', re.I)),
    ('php', re.compile(r'php/([0-9][0-9.]*)', re.I)),
    ('openssl', re.compile(r'openssl/([0-9][0-9a-z.]*)', re.I)),
    ('tomcat', re.compile(r'tomcat/([0-9][0-9.]*)', re.I)),
    ('iis', re.compile(r'microsoft-iis/([0-9][0-9.]*)', re.I)),
]
GENERATOR_PATTERNS = [
    ('wordpress', re.compile(r'wordpress ([0-9][0-9.]*)', re.I)),
    ('drupal', re.compile(r'drupal ([0-9][0-9.]*)', re.I)),
]
NAME_ONLY = ('nginx', 'apache')


def detect_software(info_headers, generator):
    found = []
    seen = set()

    def add(product, version, source, raw_value):
        key = (product, version)
        if key not in seen:
            seen.add(key)
            found.append({
                'product': product,
                'version': version,
                'source': source,
                'raw_value': raw_value[:200],
            })

    for header in ('server', 'x-powered-by', 'x-generator'):
        value = info_headers.get(header)
        if not value:
            continue
        matched = set()
        for product, pattern in HEADER_PATTERNS:
            match = pattern.search(value)
            if match:
                add(product, match.group(1), header + ' header', value)
                matched.add(product)
        # Server: nginx with no version means the owner hid it
        first_word = value.strip().lower().split(' ')[0].split('/')[0]
        if first_word in NAME_ONLY and first_word not in matched:
            add(first_word, None, header + ' header', value)

    if generator:
        for product, pattern in GENERATOR_PATTERNS:
            match = pattern.search(generator)
            if match:
                add(product, match.group(1), 'meta generator tag', generator)
    return found


def fetch_releases(product):
    slug = EOL_SLUGS.get(product)
    if slug is None:
        return None
    key = 'eol-' + slug
    data = cache_get(key, DAY)
    if data is None:
        response = httpx.get(
            EOL_URL + slug,
            headers={'User-Agent': USER_AGENT},
            timeout=15,
            follow_redirects=True,
        )
        response.raise_for_status()
        data = response.json()
        cache_set(key, data)
    return (data.get('result') or {}).get('releases') or []


def _cycle_for(version, releases):
    # The release line whose name is the longest prefix of the version,
    # cut at a number boundary so that 1.1 never matches 1.18.0
    best = None
    for release in releases:
        name = str(release.get('name') or '')
        if not name or not version.startswith(name):
            continue
        rest = version[len(name):]
        if rest and rest[0].isdigit():
            continue
        if best is None or len(name) > len(str(best.get('name'))):
            best = release
    return best


def _date(value):
    try:
        return datetime.strptime(value, '%Y-%m-%d').date()
    except (TypeError, ValueError):
        return None


def _is_older(version, latest):
    def parts(text):
        pieces = text.split('.')
        return [int(p) for p in pieces] if all(p.isdigit() for p in pieces) else None

    a, b = parts(version), parts(latest)
    if a is not None and b is not None:
        return a < b
    return version != latest  # letter releases such as OpenSSL 1.1.1k


def evaluate_lifecycle(version, releases, today=None):
    today = today or date.today()
    newest = releases[0] if releases else {}
    info = {
        'status': 'unknown',
        'cycle': None,
        'eol_from': None,
        'latest_in_cycle': None,
        'newer_patch_available': None,
        'newest_cycle': newest.get('name'),
        'newest_release': (newest.get('latest') or {}).get('name'),
        'note': '',
    }
    cycle = _cycle_for(version, releases)
    if cycle is None:
        info['note'] = 'This version was not found in the release list'
        return info

    info['cycle'] = cycle.get('name')
    info['eol_from'] = cycle.get('eolFrom')
    latest_name = (cycle.get('latest') or {}).get('name')
    info['latest_in_cycle'] = latest_name
    eol_date = _date(cycle.get('eolFrom'))

    # isEol and the date decide. isMaintained alone can mislead.
    if cycle.get('isEol') is True or (eol_date and eol_date <= today):
        info['status'] = 'eol'
    elif eol_date:
        info['status'] = 'supported'
    elif cycle.get('isMaintained') is True:
        info['status'] = 'supported'
        info['note'] = 'No end-of-life date is published for this release line'

    if latest_name:
        info['newer_patch_available'] = _is_older(version, latest_name)
    return info


def _cvss(metrics):
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get('cvssData') or {}
            severity = data.get('baseSeverity') or entries[0].get('baseSeverity')
            return data.get('baseScore'), severity
    return None, None


def _no_cves(lookup):
    return {'lookup': lookup, 'total': None, 'kev_count': None, 'top': []}


def lookup_cves(product, version):
    cpe_pair = CPE_NAMES.get(product)
    if not cpe_pair or not version:
        return _no_cves('skipped')

    cpe = f'cpe:2.3:a:{cpe_pair}:{version}:*:*:*:*:*:*:*'
    key = 'nvd-' + cpe
    cached = cache_get(key, DAY)
    if cached is not None:
        return cached

    url = NVD_URL + '?cpeName=' + quote(cpe, safe=':*') + '&isVulnerable&noRejected&resultsPerPage=200'
    headers = {'User-Agent': USER_AGENT}
    api_key = os.getenv('NVD_API_KEY')
    if api_key:
        headers['apiKey'] = api_key
    try:
        response = httpx.get(url, headers=headers, timeout=30, follow_redirects=True)
    except httpx.HTTPError as exc:
        return _no_cves('failed: ' + str(exc)[:200])
    if response.status_code != 200:
        return _no_cves(f'failed: NVD answered HTTP {response.status_code}')

    data = response.json()
    items = []
    for entry in data.get('vulnerabilities', []):
        cve = entry.get('cve', {})
        score, severity = _cvss(cve.get('metrics', {}))
        summary = ''
        for description in cve.get('descriptions', []):
            if description.get('lang') == 'en':
                summary = description.get('value', '')
                break
        items.append({
            'id': cve.get('id'),
            'score': score,
            'severity': severity,
            'in_kev': bool(cve.get('cisaExploitAdd')),
            'summary': summary[:240],
        })
    items.sort(key=lambda item: (item['in_kev'], item['score'] or 0), reverse=True)
    result = {
        'lookup': 'ok',
        'total': data.get('totalResults', len(items)),
        'kev_count': sum(1 for item in items if item['in_kev']),
        'top': items[:10],
    }
    cache_set(key, result)
    return result


def analyze_software(info_headers, generator):
    results = []
    for item in detect_software(info_headers, generator):
        entry = dict(item)
        entry['confidence'] = 'medium'
        entry['confidence_reason'] = (
            'The version text comes from the site itself, and fixes can be '
            'backported without changing it'
        )
        version = item['version']
        try:
            releases = fetch_releases(item['product'])
            if releases is None:
                entry['lifecycle'] = {'status': 'unknown', 'note': 'No lifecycle data for this product'}
            elif version is None:
                entry['lifecycle'] = {'status': 'unknown', 'note': 'The version is hidden, so the lifecycle cannot be checked'}
            else:
                entry['lifecycle'] = evaluate_lifecycle(version, releases)
        except (httpx.HTTPError, ValueError) as exc:
            entry['lifecycle'] = {'status': 'unknown', 'note': 'Lifecycle lookup failed: ' + str(exc)[:200]}
        entry['cves'] = lookup_cves(item['product'], version)
        results.append(entry)
    return results