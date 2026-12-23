import os

from .crypto_patterns import RULES

MAX_MATCHES_PER_FILE = 100
MAX_MATCHES_TOTAL = 1000
MAX_LINE = 1000

EXTENSION_LANGUAGES = {
    '.py': 'python', '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript',
    '.ts': 'typescript', '.tsx': 'typescript', '.java': 'java', '.kt': 'kotlin',
    '.go': 'go', '.rb': 'ruby', '.php': 'php', '.cs': 'csharp', '.c': 'c', '.h': 'c',
    '.cpp': 'cpp', '.hpp': 'cpp', '.rs': 'rust', '.swift': 'swift', '.sh': 'shell',
    '.yml': 'config', '.yaml': 'config', '.json': 'config', '.toml': 'config',
    '.ini': 'config', '.cfg': 'config', '.conf': 'config', '.properties': 'config',
    '.xml': 'config', '.env': 'config', '.tf': 'config',
}
COMMENT_STARTS = ('#', '//', '*', '/*', '--', ';')
TEST_WORDS = {
    'test', 'tests', 'spec', 'specs', 'example', 'examples',
    'sample', 'samples', 'mock', 'mocks', 'fixture', 'fixtures',
}
DOWNGRADE = {'high': 'medium', 'medium': 'low'}


def _language(path):
    base = os.path.basename(path).lower()
    if base == '.env' or base.startswith('.env.') or base == 'dockerfile':
        return 'config'
    return EXTENSION_LANGUAGES.get(os.path.splitext(base)[1])


def _in_test_path(path):
    text = path.lower()
    for char in '/._-':
        text = text.replace(char, ' ')
    return any(part in TEST_WORDS for part in text.split())


def _snippet(line, rule, match):
    # Never keep the secret itself
    if rule['redact_all']:
        return '[private key block]'
    if rule['redact']:
        span = match.group(0)
        cut = min((i for i in (span.find('='), span.find(':')) if i >= 0), default=len(span) - 1)
        return (line[:match.start()] + span[:cut + 1]).strip()[:150] + ' [redacted]'
    return line.strip()[:200]


def _scan_file(path, content, language, limit):
    matches = []
    in_tests = _in_test_path(path)
    seen = set()
    text = content.decode('utf-8', errors='ignore')
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line[:MAX_LINE]
        stripped = line.strip()
        if not stripped:
            continue
        is_comment = stripped.startswith(COMMENT_STARTS)
        for rule in RULES:
            if rule['languages'] and language not in rule['languages']:
                continue
            match = rule['regex'].search(line)
            if match is None:
                continue
            matched_text = match.group(0).lower()
            if any(ignored in matched_text for ignored in rule['ignore_words']):
                continue
            name = match.group(1).upper() if rule['use_match_name'] else rule['name']
            if (number, name) in seen:
                continue
            seen.add((number, name))
            confidence = rule['confidence']
            if is_comment or in_tests:
                confidence = DOWNGRADE.get(confidence, confidence)
            matches.append({
                'asset_type': 'code_match',
                'algorithm': name,
                'quantum_vulnerable': True if rule['category'] == 'quantum_vulnerable' else None,
                'location': f'{path}:{number}',
                'raw': {
                    'rule_id': rule['id'],
                    'category': rule['category'],
                    'language': language,
                    'line': number,
                    'snippet': _snippet(line, rule, match),
                    'confidence': confidence,
                    'in_comment': is_comment,
                    'in_test_path': in_tests,
                    'note': rule['note'],
                },
            })
            if len(matches) >= limit:
                return matches
    return matches


def scan_code(files):
    assets = []
    for path, content in files:
        language = _language(path)
        if language is None or bytes([0]) in content[:2000]:
            continue
        room = MAX_MATCHES_TOTAL - len(assets)
        if room <= 0:
            break
        assets.extend(_scan_file(path, content, language, min(room, MAX_MATCHES_PER_FILE)))
    if len(assets) >= MAX_MATCHES_TOTAL:
        assets.append({
            'asset_type': 'scan_note',
            'algorithm': 'code',
            'location': '',
            'raw': {'error': 'Match limit reached, so later files were not fully checked'},
        })
    return assets