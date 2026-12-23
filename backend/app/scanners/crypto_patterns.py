import re

QUOTES = chr(34) + chr(39)  # the two quote characters
QUOTE = '[' + QUOTES + ']'
NOT_QUOTE = '[^' + QUOTES + ' ]'
BEFORE = '(?<![A-Za-z0-9_])'
AFTER = '(?![A-Za-z0-9_])'

IGNORE_WORDS = (
    'example', 'changeme', 'change_me', 'your_', 'your-', 'xxxx',
    'placeholder', 'dummy', 'sample', 'os.environ', 'getenv',
    'process.env', '${', '{{', '<',
)
SECRET_WORDS = '(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|token)'


def word(options, flags=re.I):
    # Matches any of the names as a whole word
    return re.compile(BEFORE + '(' + '|'.join(options) + ')' + AFTER, flags)


def rule(rule_id, name, category, regex, confidence, note, **extra):
    data = {
        'id': rule_id,
        'name': name,
        'category': category,
        'regex': regex,
        'confidence': confidence,
        'note': note,
        'languages': None,
        'redact': False,
        'redact_all': False,
        'use_match_name': False,
        'ignore_words': (),
    }
    data.update(extra)
    return data


RULES = [
    rule('hash-md5', 'MD5', 'weak_hash', word(['md5']), 'medium',
         'MD5 is broken: attackers can create collisions cheaply'),
    rule('hash-sha1', 'SHA-1', 'weak_hash', word(['sha-?1']), 'medium',
         'SHA-1 collisions have been demonstrated and it is deprecated for signatures'),
    rule('cipher-des', 'DES / 3DES', 'weak_cipher',
         word(['DES', 'DESede', '3DES', 'TripleDES', 'DES3', 'DES_EDE3'], flags=0), 'medium',
         'DES has a 56-bit key and 3DES is deprecated'),
    rule('cipher-rc4', 'RC4', 'weak_cipher', word(['RC4', 'ARC4', 'ARCFOUR']), 'medium',
         'RC4 has known biases and is prohibited in TLS'),
    rule('cipher-legacy', 'Legacy block cipher', 'weak_cipher',
         word(['Blowfish', 'BLOWFISH', 'RC2', 'IDEA', 'CAST5'], flags=0), 'low',
         'Old cipher with a small 64-bit block, prefer AES'),
    rule('mode-ecb', 'ECB mode', 'weak_mode', word(['MODE_ECB', 'ECB'], flags=0), 'medium',
         'ECB leaks patterns in the data, use GCM or another authenticated mode'),
    rule('mode-aes-default', 'AES without a mode (defaults to ECB)', 'weak_mode',
         re.compile('Cipher[.]getInstance[(] *' + QUOTE + 'AES' + QUOTE), 'high',
         'In Java, plain AES means ECB mode', languages=('java', 'kotlin')),
    rule('key-small', 'Small key size', 'small_key',
         re.compile('(rsa|key_?size|key_?length|genrsa|keygen)[^0-9]{0,30}(512|768|1024)(?![0-9])', re.I),
         'medium', 'Keys below 2048 bits are too small for RSA or Diffie-Hellman'),
    rule('secret-quoted', 'Hardcoded secret', 'hardcoded_secret',
         re.compile(SECRET_WORDS + '[A-Za-z0-9_]*' + QUOTE + '? *[:=] *' + QUOTE + NOT_QUOTE + '{6,}' + QUOTE, re.I),
         'medium', 'A secret written into source can leak with the code, use an environment variable or a vault',
         redact=True, ignore_words=IGNORE_WORDS),
    rule('secret-config', 'Hardcoded secret', 'hardcoded_secret',
         re.compile('^ *(export +)?[A-Za-z0-9_.-]*' + SECRET_WORDS + '[A-Za-z0-9_.-]* *[:=] *[^ #]{8,}', re.I),
         'medium', 'A secret written into a config file can leak with the code, use an environment variable or a vault',
         languages=('config',), redact=True, ignore_words=IGNORE_WORDS),
    rule('secret-private-key', 'Private key in source', 'hardcoded_secret',
         re.compile('-----BEGIN [A-Z ]*PRIVATE KEY-----'), 'high',
         'A private key stored in code is exposed to everyone who can read the code', redact_all=True),
    rule('tls-verify-off', 'TLS verification disabled', 'tls_misconfig',
         re.compile('verify *= *False|rejectUnauthorized *: *false|InsecureSkipVerify *: *true|'
                    '_create_unverified_context|CURLOPT_SSL_VERIFYPEER[^0-9a-z]*(0|false)', re.I),
         'high', 'Turning off certificate checks lets an attacker impersonate the server'),
    rule('tls-old-protocol', 'Obsolete TLS or SSL version', 'old_protocol',
         re.compile(BEFORE + '(SSLv2|SSLv3|TLSv1|TLSv1_0|TLSv1[.]0|TLSv1_1|TLSv1[.]1|PROTOCOL_TLSv1)(?![A-Za-z0-9_.])'),
         'high', 'SSL 2, SSL 3, TLS 1.0 and TLS 1.1 are obsolete, use TLS 1.2 or 1.3'),
    rule('pubkey-algorithm', 'Public-key algorithm', 'quantum_vulnerable',
         word(['RSA', 'ECDSA', 'ECDH', 'ECDHE', 'DSA', 'X25519', 'Ed25519',
               'secp256r1', 'secp384r1', 'prime256v1']),
         'medium', 'Classical public-key algorithm that a future quantum computer could break',
         use_match_name=True),
]