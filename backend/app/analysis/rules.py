from .quantum import key_exchange_severity
from .scoring import SEVERITY_ORDER

SESSION_WORDS = ('sess', 'sid', 'auth', 'token', 'login', 'jwt')
KEY_AGREEMENT = ('ECDH', 'ECDHE', 'X25519')
WEAK_CIPHER_WORDS = ('RC4', 'DES', 'NULL', 'EXPORT', 'MD5', 'ANON')


def finding(rule_id, category, severity, confidence, message, evidence,
            recommendation, effort=3, reference=None):
    # effort: 1 = minutes, 2 = hours, 3 = days, 4 = weeks, 5 = a project
    return {
        'rule_id': rule_id,
        'category': category,
        'severity': severity,
        'confidence': confidence,
        'message': message,
        'evidence': evidence,
        'reference': reference,
        'recommendation': recommendation,
        'effort': effort,
    }


# ---------- certificates (live sites and uploaded files) ----------

def cert_expiry(asset, ctx):
    after, before, where = asset['not_after'], asset['not_before'], asset['location']
    if after is None:
        return []
    if after < ctx['now']:
        return [finding(
            'cert-expired', 'expired', 'critical', 'high',
            f'The certificate expired on {after:%Y-%m-%d}',
            f'{where}: valid until {after:%Y-%m-%d}',
            'Renew the certificate now and set up automatic renewal', effort=1,
        )]
    days_left = (after - ctx['now']).days
    lifetime = (after - before).days if before else 90
    # Short-lived certificates renew often, so the warning window scales with lifetime
    warn_days = max(7, min(30, lifetime // 5))
    if days_left <= warn_days:
        return [finding(
            'cert-expiring-soon', 'expired', 'medium' if days_left <= 7 else 'low', 'high',
            f'The certificate expires in {days_left} days',
            f'{where}: valid until {after:%Y-%m-%d}. For a {lifetime}-day certificate the warning window is {warn_days} days',
            'Renew the certificate, or confirm that automatic renewal is working', effort=1,
        )]
    return []


def cert_verification(asset, ctx):
    verification = asset['raw'].get('verification')
    if not verification:
        return []
    ok, reason, where = verification.get('ok'), verification.get('reason') or '', asset['location']
    lowered = reason.lower()
    if ok is True:
        return []
    if ok is None:
        return [finding(
            'cert-unverified', 'info', 'info', 'low',
            'The certificate chain could not be verified',
            f'{where}: {reason}',
            'Scan again. If it keeps failing, check that the site is reachable', effort=1,
        )]
    if 'expired' in lowered:
        return []  # already reported by cert-expired
    if 'self-signed' in lowered or 'self signed' in lowered:
        rule_id, message = 'cert-self-signed', 'The certificate is self-signed, so browsers will not trust it'
    elif 'hostname mismatch' in lowered or 'host name mismatch' in lowered:
        rule_id, message = 'cert-hostname-mismatch', 'The certificate does not match the site name'
    else:
        rule_id, message = 'cert-untrusted', 'The certificate chain is not trusted'
    return [finding(
        rule_id, 'config', 'high', 'high', message, f'{where}: {reason}',
        'Install a certificate from a trusted authority that covers this host name, with the full chain',
        effort=2,
    )]


def cert_key_and_signature(asset, ctx):
    raw, where = asset['raw'], asset['location']
    algorithm, size = asset['algorithm'], asset['key_size']
    found = []
    weak = (algorithm in ('RSA', 'DSA') and size and size < 2048) or (
        algorithm in ('ECDSA', 'EC') and size and size < 224)
    if weak:
        critical = algorithm in ('RSA', 'DSA') and size < 1024
        found.append(finding(
            'cert-weak-key', 'weak', 'critical' if critical else 'high', 'high',
            f'The certificate uses a {algorithm} key of only {size} bits',
            f'{where}: {algorithm}-{size}',
            'Issue a new certificate with RSA 3072 or ECDSA P-256 or stronger', effort=2,
            reference='NIST SP 800-57 and SP 800-131A',
        ))
    sig = raw.get('signature_hash')
    if sig in ('md5', 'sha1'):
        sig_name = raw.get('signature_algorithm')
        found.append(finding(
            'cert-weak-signature', 'weak', 'high', 'high',
            f'The certificate is signed with {sig.upper()}',
            f'{where}: signature algorithm {sig_name}',
            'Reissue the certificate with a SHA-256 or stronger signature', effort=2,
        ))
    return found


def cert_quantum(asset, ctx):
    if not asset['quantum_vulnerable']:
        return []
    algorithm, size, where = asset['algorithm'], asset['key_size'], asset['location']
    label = algorithm if not size else f'{algorithm}-{size}'
    return [finding(
        'quantum-cert-signature', 'quantum', 'low', 'high',
        f'The certificate relies on {label}, which a future quantum computer could break',
        f'{where}: certificate signatures cannot be recorded today and forged later, so this is a migration-planning item and does not depend on how long your data must stay secret',
        'Plan a move to post-quantum or hybrid certificates (ML-DSA) once your certificate authority offers them',
        effort=4, reference='NIST FIPS 204 (ML-DSA)',
    )]


# ---------- TLS protocols and ciphers ----------

def protocol_legacy(asset, ctx):
    raw, name, where = asset['raw'], asset['algorithm'], asset['location']
    if name not in ('TLSv1.0', 'TLSv1.1'):
        return []
    status = raw.get('status')
    if status == 'supported':
        cipher = raw.get('cipher')
        return [finding(
            'tls-legacy-protocol', 'weak', 'high' if name == 'TLSv1.0' else 'medium', 'high',
            f'The server still accepts {name}',
            f'{where}: a handshake succeeded with {name} using {cipher}',
            'Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3 (nginx: ssl_protocols TLSv1.2 TLSv1.3;)',
            effort=1, reference='RFC 8996',
        )]
    if status in ('untestable', 'unknown'):
        detail = raw.get('detail')
        return [finding(
            'tls-legacy-untested', 'info', 'info', 'low',
            f'Could not test whether {name} is accepted',
            f'{where}: {detail}',
            'Check with another tool, such as SSL Labs, to be sure', effort=1,
        )]
    return []


def protocol_tls13(asset, ctx):
    if asset['algorithm'] != 'TLSv1.3' or asset['raw'].get('status') != 'not_supported':
        return []
    where = asset['location']
    return [finding(
        'tls-no-tls13', 'config', 'low', 'medium',
        'The server does not offer TLS 1.3',
        f'{where}: the TLS 1.3 probe was refused',
        'Enable TLS 1.3, which is faster and removes weak options', effort=1,
    )]


def protocol_forward_secrecy(asset, ctx):
    raw, name, where = asset['raw'], asset['algorithm'], asset['location']
    cipher = raw.get('cipher') or ''
    if raw.get('status') != 'supported' or name == 'TLSv1.3' or not cipher:
        return []
    if cipher.upper().startswith(('ECDHE', 'DHE', 'EDH')):
        return []
    return [finding(
        'tls-no-forward-secrecy', 'weak', 'medium', 'medium',
        f'{name} negotiated {cipher}, which has no forward secrecy',
        f'{where}: the cipher name does not start with ECDHE or DHE',
        'Prefer ECDHE cipher suites, so that a stolen server key cannot decrypt old recordings', effort=2,
    )]


def cipher_weak(asset, ctx):
    cipher, size, where = asset['algorithm'] or '', asset['key_size'], asset['location']
    if any(word in cipher.upper() for word in WEAK_CIPHER_WORDS) or (size and size < 128):
        return [finding(
            'cipher-weak', 'weak', 'high', 'high',
            f'The negotiated cipher {cipher} is weak',
            f'{where}: {cipher}, {size} bits',
            'Allow only AES-GCM or ChaCha20-Poly1305 cipher suites', effort=2,
        )]
    return []


def cipher_quantum(asset, ctx):
    years, where = ctx['lifetime'], asset['location']
    protocol, cipher = asset['raw'].get('protocol'), asset['algorithm']
    return [finding(
        'quantum-key-exchange', 'quantum', key_exchange_severity(years), 'low',
        'The key exchange is probably classical, so recorded traffic could be decrypted by a future quantum computer',
        f'{where}: {protocol} negotiated {cipher}. This scan cannot see the key exchange group, so a hybrid post-quantum exchange such as X25519MLKEM768 would not be detected. Your data must stay secret for {years} years',
        'Enable hybrid post-quantum key exchange (X25519MLKEM768) where your server or CDN supports it. It matters most for data that must stay secret for many years',
        effort=3, reference='NIST FIPS 203 (ML-KEM)',
    )]


# ---------- HTTP, cookies, protection and DNS ----------

def http_redirect(asset, ctx):
    plain = asset['raw'].get('http_to_https') or {}
    if plain.get('result') is not False:
        return []
    detail, where = plain.get('detail'), asset['location']
    return [finding(
        'http-no-https-redirect', 'config', 'medium', 'medium',
        'Plain HTTP is not redirected to HTTPS',
        f'{where}: {detail}. Sites on the browser HSTS preload list may still be protected, and this scan does not check that list',
        'Redirect every HTTP request to HTTPS with a 301 and add an HSTS header', effort=1,
        reference='OWASP Transport Layer Security Cheat Sheet',
    )]


def http_headers(asset, ctx):
    raw, where = asset['raw'], asset['location']
    headers = raw.get('security_headers') or {}
    hsts = raw.get('hsts')
    csp = headers.get('content-security-policy') or ''
    found = []

    if not headers.get('strict-transport-security'):
        found.append(finding(
            'hsts-missing', 'config', 'medium', 'medium',
            'The site does not send an HSTS header',
            f'{where}: no Strict-Transport-Security header. Sites on the browser HSTS preload list may still be protected, and this scan does not check that list',
            'Send Strict-Transport-Security: max-age=31536000; includeSubDomains', effort=1,
            reference='RFC 6797',
        ))
    elif hsts and hsts.get('max_age') is not None and hsts['max_age'] < 15552000:
        age = hsts['max_age']
        found.append(finding(
            'hsts-short', 'config', 'low', 'high',
            'The HSTS lifetime is short',
            f'{where}: max-age is {age} seconds, less than 180 days',
            'Raise max-age to at least 31536000 (one year)', effort=1,
        ))
    if not csp:
        found.append(finding(
            'csp-missing', 'config', 'medium', 'high',
            'No Content-Security-Policy header',
            f'{where}: the header is missing',
            'Add a Content-Security-Policy that limits where scripts can load from. Start in report-only mode', effort=3,
            reference='OWASP Content Security Policy Cheat Sheet',
        ))
    if (headers.get('x-content-type-options') or '').lower() != 'nosniff':
        found.append(finding(
            'xcto-missing', 'config', 'low', 'high',
            'X-Content-Type-Options is not set to nosniff',
            f'{where}: the header is missing or has another value',
            'Send X-Content-Type-Options: nosniff', effort=1,
        ))
    if not headers.get('x-frame-options') and 'frame-ancestors' not in csp.lower():
        found.append(finding(
            'frame-protection-missing', 'config', 'low', 'high',
            'The page can be embedded in other sites (clickjacking)',
            f'{where}: no X-Frame-Options header and no frame-ancestors rule',
            'Send X-Frame-Options: DENY or a Content-Security-Policy frame-ancestors rule', effort=1,
        ))
    if not headers.get('referrer-policy'):
        found.append(finding(
            'referrer-policy-missing', 'config', 'low', 'high',
            'No Referrer-Policy header',
            f'{where}: the header is missing',
            'Send Referrer-Policy: strict-origin-when-cross-origin', effort=1,
        ))
    info = raw.get('info_headers') or {}
    for name in ('x-powered-by', 'x-aspnet-version'):
        if info.get(name):
            value = info[name]
            found.append(finding(
                'info-header-disclosure', 'config', 'low', 'high',
                f'The {name} header reveals technology details',
                f'{where}: {name}: {value}',
                'Remove the header. Hiding it is not a fix for old software, but it gives attackers less to work with',
                effort=1,
            ))
    return found


def cookie_flags(asset, ctx):
    raw, where = asset['raw'], asset['location']
    name = raw.get('name') or asset['algorithm'] or 'cookie'
    secure, httponly, samesite = raw.get('secure'), raw.get('httponly'), raw.get('samesite')
    session_like = any(word in name.lower() for word in SESSION_WORDS)
    problems = []
    if not secure:
        problems.append(('Secure', 'medium' if session_like else 'low'))
    if not httponly:
        problems.append(('HttpOnly', 'medium' if session_like else 'info'))
    if not samesite:
        problems.append(('SameSite', 'low' if session_like else 'info'))
    if not problems:
        return []
    severity = min((level for _, level in problems), key=SEVERITY_ORDER.index)
    missing = ', '.join(flag for flag, _ in problems)
    return [finding(
        'cookie-flags', 'config', severity, 'high',
        f'Cookie {name} is missing: {missing}',
        f'{where}: Secure={secure}, HttpOnly={httponly}, SameSite={samesite}',
        'Set Secure, HttpOnly and SameSite=Lax (or Strict) on cookies, especially those that carry sessions',
        effort=1, reference='OWASP Session Management Cheat Sheet',
    )]


def protection_detected(asset, ctx):
    raw = asset['raw']
    provider, kind = raw.get('provider'), raw.get('kind')
    clues = ', '.join(raw.get('evidence') or [])
    return [finding(
        'info-protection-detected', 'info', 'info', 'medium',
        f'A {kind} appears to be in front of the site: {provider}',
        f'Clues: {clues}',
        'No action needed', effort=1,
    )]


def dns_caa(asset, ctx):
    raw, where = asset['raw'], asset['location']
    if raw.get('checked') and not raw.get('records'):
        return [finding(
            'dns-no-caa', 'config', 'low', 'high',
            'No CAA record limits which authorities may issue certificates',
            f'{where}: no CAA record found for the domain or its parents',
            'Add a CAA record that names only the authorities you use', effort=1,
            reference='RFC 8659',
        )]
    return []
# ---------- software ----------

def software_rules(asset, ctx):
    raw, source = asset['raw'], asset['location']
    product, version = raw.get('product'), raw.get('version')
    label = f'{product} {version}' if version else f'{product}'
    lifecycle = raw.get('lifecycle') or {}
    cves = raw.get('cves') or {}
    found = []

    if version is None:
        return [finding(
            'software-version-hidden', 'info', 'info', 'medium',
            f'{product} is named but its version is hidden',
            f'Seen in the {source}. Hiding the version is good practice, but it means freshness cannot be checked',
            'No action needed. Keep the software updated regardless', effort=1,
        )]

    if lifecycle.get('status') == 'eol':
        cycle, eol_from = lifecycle.get('cycle'), lifecycle.get('eol_from')
        newest = lifecycle.get('newest_release') or lifecycle.get('newest_cycle') or 'the newest release'
        found.append(finding(
            'software-eol', 'software', 'high', 'medium',
            f'{label} is past its end of life',
            f'Seen in the {source}. Release line {cycle} reached end of life on {eol_from}',
            f'Upgrade to a supported release. The newest is {newest}', effort=3,
            reference='endoflife.date',
        ))
    elif lifecycle.get('newer_patch_available'):
        latest = lifecycle.get('latest_in_cycle')
        found.append(finding(
            'software-patch-behind', 'software', 'low', 'low',
            f'A newer patch release of {product} exists in the same line',
            f'Seen in the {source}. The latest in this line is {latest}. Your provider may already have back-ported fixes without changing the version',
            f'Update to {latest}, or confirm that security patches are applied', effort=2,
        ))

    if cves.get('lookup') == 'ok' and (cves.get('total') or 0) > 0:
        top = cves.get('top') or []
        total, kev = cves.get('total'), cves.get('kev_count') or 0
        best = top[0] if top else {}
        score = best.get('score') or 0
        if kev > 0:
            severity = 'critical'
        elif score >= 7:
            severity = 'high'
        elif score >= 4:
            severity = 'medium'
        else:
            severity = 'low'
        names = []
        for entry in top[:3]:
            cve_id, cve_score = entry.get('id'), entry.get('score')
            names.append(f'{cve_id} (score {cve_score})')
        listing = ', '.join(names)
        kev_text = f' {kev} of them are on the CISA list of exploited vulnerabilities.' if kev else ''
        best_id = best.get('id')
        found.append(finding(
            'software-known-cves', 'software', severity, 'medium',
            f'{label} is potentially affected by {total} known vulnerabilities',
            f'Based only on the version shown in the {source}. Highest scores: {listing}.{kev_text}',
            'Update to a supported release and check your vendor advisories, because fixes are often back-ported without a version change',
            effort=3,
            reference=f'https://nvd.nist.gov/vuln/detail/{best_id}' if best_id else 'NVD',
        ))
    elif str(cves.get('lookup', '')).startswith('failed'):
        lookup = cves.get('lookup')
        found.append(finding(
            'software-cve-unavailable', 'info', 'info', 'low',
            'The known-vulnerability lookup was not available',
            f'{label}: {lookup}',
            'Run the scan again later', effort=1,
        ))
    return found


# ---------- code and files ----------

# rule id -> (category, severity, recommendation, effort)
CODE_RULES = {
    'hash-md5': ('weak', 'high', 'Replace MD5 with SHA-256 or SHA-3. For passwords use Argon2, scrypt or bcrypt', 1),
    'hash-sha1': ('weak', 'medium', 'Replace SHA-1 with SHA-256 or SHA-3', 1),
    'cipher-des': ('weak', 'high', 'Replace DES and 3DES with AES-256-GCM', 2),
    'cipher-rc4': ('weak', 'high', 'Replace RC4 with AES-GCM or ChaCha20-Poly1305', 2),
    'cipher-legacy': ('weak', 'low', 'Replace the legacy cipher with AES-GCM or ChaCha20-Poly1305', 2),
    'mode-ecb': ('weak', 'high', 'Use an authenticated mode such as AES-GCM with a fresh random nonce for every message', 2),
    'mode-aes-default': ('weak', 'high', 'Name the mode explicitly, for example AES/GCM/NoPadding', 1),
    'key-small': ('weak', 'high', 'Use RSA 3072 or larger, or an elliptic curve such as P-256', 2),
    'secret-quoted': ('secret', 'high', 'Remove the secret from the code, replace it, and load it from an environment variable or a secrets manager', 2),
    'secret-config': ('secret', 'high', 'Remove the secret from the file, replace it, and load it from an environment variable or a secrets manager', 2),
    'secret-private-key': ('secret', 'critical', 'Remove the key from the code, treat it as compromised and replace it', 3),
    'tls-verify-off': ('config', 'high', 'Turn certificate verification back on and fix the trust problem instead of disabling checks', 1),
    'tls-old-protocol': ('config', 'high', 'Require TLS 1.2 or 1.3', 1),
}


def code_rules(asset, ctx):
    raw, where, name = asset['raw'], asset['location'], asset['algorithm']
    rule_id = raw.get('rule_id')
    confidence = raw.get('confidence') or 'low'
    snippet, note = raw.get('snippet'), raw.get('note')
    if rule_id == 'pubkey-algorithm':
        # Key agreement protects secrecy, so the shelf life matters. Signatures do not.
        severity = key_exchange_severity(ctx['lifetime']) if name in KEY_AGREEMENT else 'low'
        return [finding(
            'quantum-code-pubkey', 'quantum', severity, confidence,
            f'{name} is used in the code and a future quantum computer could break it',
            f'{where}: {snippet}',
            'Record this use in your crypto inventory and plan a move to ML-KEM for key exchange or ML-DSA for signatures, ideally in hybrid mode',
            effort=4, reference='NIST FIPS 203 and 204',
        )]
    spec = CODE_RULES.get(rule_id)
    if spec is None:
        return []
    category, severity, recommendation, effort = spec
    return [finding(
        f'code-{rule_id}', category, severity, confidence,
        f'{name} found in the code: {note}',
        f'{where}: {snippet}',
        recommendation, effort=effort,
    )]


def key_rules(asset, ctx):
    raw, where = asset['raw'], asset['location']
    algorithm, size = asset['algorithm'], asset['key_size']
    found = []
    if asset['asset_type'] == 'private_key':
        encrypted, key_format = raw.get('encrypted'), raw.get('format')
        found.append(finding(
            'private-key-in-upload', 'secret', 'medium' if encrypted else 'critical', 'high',
            'A private key file is included in the upload',
            f'{where}: {key_format}, encrypted: {encrypted}',
            'Remove private keys from the project and its history, replace them, and keep keys in a secrets manager or hardware module',
            effort=3,
        ))
    weak = (algorithm in ('RSA', 'DSA') and size and size < 2048) or (
        algorithm == 'EC' and size and size < 224)
    if weak:
        critical = algorithm in ('RSA', 'DSA') and size < 1024
        found.append(finding(
            'key-weak-size', 'weak', 'critical' if critical else 'high', 'high',
            f'A {algorithm} key of only {size} bits',
            f'{where}: {algorithm}-{size}',
            'Use RSA 3072 or an elliptic curve such as P-256 or stronger', effort=2,
            reference='NIST SP 800-57 and SP 800-131A',
        ))
    if asset['quantum_vulnerable']:
        label = algorithm if not size else f'{algorithm}-{size}'
        found.append(finding(
            'quantum-key-asset', 'quantum', 'low', 'high',
            f'{label} keys could be broken by a future quantum computer',
            f'{where}: classical public-key cryptography',
            'Record the key in your crypto inventory and plan a move to post-quantum algorithms (ML-KEM, ML-DSA)',
            effort=4, reference='NIST FIPS 203 and 204',
        ))
    return found


def keystore_rules(asset, ctx):
    raw, where, kind = asset['raw'], asset['location'], asset['algorithm']
    if raw.get('opens_without_password') is True:
        return [finding(
            'keystore-no-password', 'secret', 'high', 'high',
            'A keystore opens without a password',
            f'{where}: the {kind} file could be opened with no password',
            'Protect the keystore with a strong password and keep it out of the project', effort=1,
        )]
    return [finding(
        'keystore-in-upload', 'secret', 'low', 'high',
        'A keystore file is included in the upload',
        f'{where}: {kind}',
        'Avoid committing keystores. If one is needed, use a strong password and keep both out of the repository',
        effort=2,
    )]


# ---------- failed checks ----------

def note_rule(asset, ctx):
    name, error, where = asset['algorithm'], asset['raw'].get('error'), asset['location']
    place = f' ({where})' if where else ''
    return [finding(
        'check-failed', 'info', 'info', 'high',
        f'The {name} check did not finish{place}',
        str(error),
        'Fix the cause and scan again. The score range is wider while a check is missing', effort=1,
    )]


RULES = {
    'certificate': [cert_expiry, cert_verification, cert_key_and_signature, cert_quantum],
    'protocol': [protocol_legacy, protocol_tls13, protocol_forward_secrecy],
    'cipher': [cipher_weak, cipher_quantum],
    'http_response': [http_redirect, http_headers],
    'cookie': [cookie_flags],
    'protection': [protection_detected],
    'dns': [dns_caa],
    'software': [software_rules],
    'code_match': [code_rules],
    'private_key': [key_rules],
    'public_key': [key_rules],
    'keystore': [keystore_rules],
    'scan_note': [note_rule],
}