import os

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from .tls_scanner import parse_certificate

PEM_EXTENSIONS = {'.pem', '.crt', '.cer', '.cert', '.key', '.pub', '.der'}
DER_EXTENSIONS = {'.der', '.cer', '.crt', '.cert'}
KEYSTORE_EXTENSIONS = {'.p12', '.pfx', '.jks', '.keystore'}
CERT_LABELS = {'CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE'}


def _describe(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return 'RSA', pub.key_size, None
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return 'EC', pub.curve.key_size, pub.curve.name
    if isinstance(pub, dsa.DSAPublicKey):
        return 'DSA', pub.key_size, None
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return 'Ed25519', 256, None
    if isinstance(pub, ed448.Ed448PublicKey):
        return 'Ed448', 456, None
    return type(pub).__name__, None, None


def _pem_blocks(text):
    # Splits a text file into its PEM blocks: (label, block text)
    blocks = []
    for chunk in text.split('-----BEGIN ')[1:]:
        label = chunk.split('-----', 1)[0]
        body = chunk.split('-----END ', 1)[0]
        blocks.append((label, '-----BEGIN ' + body + '-----END ' + label + '-----'))
    return blocks


def _certificate_asset(path, der):
    cert = parse_certificate(der)
    return {
        'asset_type': 'certificate',
        'algorithm': cert['algorithm'],
        'key_size': cert['key_size'],
        'quantum_vulnerable': True,
        'location': path[:1000],
        'not_before': cert['not_before'],
        'not_after': cert['not_after'],
        'raw': {**cert['raw'], 'file': path},
    }


def _key_asset(path, label, key, private, encrypted=False):
    # Only facts about the key are kept, never the key itself
    if key is None:
        algorithm, key_size, curve = None, None, None
    else:
        pub = key.public_key() if private else key
        algorithm, key_size, curve = _describe(pub)
    return {
        'asset_type': 'private_key' if private else 'public_key',
        'algorithm': algorithm,
        'key_size': key_size,
        'quantum_vulnerable': True if algorithm else None,
        'location': path[:1000],
        'raw': {'format': label, 'curve': curve, 'encrypted': encrypted, 'file': path},
    }


def _load_private(path, label, data):
    try:
        if label == 'OPENSSH PRIVATE KEY':
            key = serialization.load_ssh_private_key(data, password=None)
        else:
            key = serialization.load_pem_private_key(data, password=None)
    except TypeError:  # a password is needed, so the key is encrypted
        return _key_asset(path, label, None, True, encrypted=True)
    return _key_asset(path, label, key, True)


def _pem_file(path, extension, content):
    if b'-----BEGIN' not in content:
        if extension not in DER_EXTENSIONS:
            return []
        cert = x509.load_der_x509_certificate(content)
        return [_certificate_asset(path, cert.public_bytes(serialization.Encoding.DER))]

    assets = []
    for label, block in _pem_blocks(content.decode('utf-8', errors='ignore')):
        data = block.encode('utf-8')
        if label in CERT_LABELS:
            cert = x509.load_pem_x509_certificate(data)
            assets.append(_certificate_asset(path, cert.public_bytes(serialization.Encoding.DER)))
        elif label == 'ENCRYPTED PRIVATE KEY':
            assets.append(_key_asset(path, label, None, True, encrypted=True))
        elif label.endswith('PRIVATE KEY'):
            assets.append(_load_private(path, label, data))
        elif label in ('PUBLIC KEY', 'RSA PUBLIC KEY'):
            assets.append(_key_asset(path, label, serialization.load_pem_public_key(data), False))
    return assets


def _keystore(path, extension, content):
    opens_without_password = None
    if extension in ('.p12', '.pfx'):
        kind = 'PKCS12'
        try:
            pkcs12.load_key_and_certificates(content, None)
            opens_without_password = True
        except ValueError:
            opens_without_password = False  # protected, or not a valid file
    elif content[:4] == bytes([0xFE, 0xED, 0xFE, 0xED]):
        kind = 'JKS'
    elif content[:4] == bytes([0xCE, 0xCE, 0xCE, 0xCE]):
        kind = 'JCEKS'
    else:
        kind = 'unknown keystore'
    return {
        'asset_type': 'keystore',
        'algorithm': kind,
        'location': path[:1000],
        'raw': {'file': path, 'opens_without_password': opens_without_password},
    }


def scan_files(files):
    assets = []
    for path, content in files:
        extension = os.path.splitext(path)[1].lower()
        try:
            if extension in KEYSTORE_EXTENSIONS:
                assets.append(_keystore(path, extension, content))
            elif extension in PEM_EXTENSIONS:
                assets.extend(_pem_file(path, extension, content))
        except Exception as exc:  # one unreadable file must not stop the rest
            assets.append({
                'asset_type': 'scan_note',
                'algorithm': 'files',
                'location': path[:1000],
                'raw': {'error': str(exc)[:300]},
            })
    return assets