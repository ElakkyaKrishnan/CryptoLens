import json
import uuid
from datetime import datetime, timezone

TOOL = {'type': 'application', 'name': 'CryptoLens', 'version': '0.1'}

# algorithm name (upper case) -> CycloneDX primitive
PRIMITIVES = {
    'RSA': 'pke', 'DSA': 'signature', 'ECDSA': 'signature', 'ED25519': 'signature',
    'ED448': 'signature', 'EC': 'other', 'ECDH': 'key-agree', 'ECDHE': 'key-agree',
    'X25519': 'key-agree', 'MD5': 'hash', 'SHA-1': 'hash', 'RC4': 'stream-cipher',
    'DES / 3DES': 'block-cipher',
}
QUANTUM_WORDS = ('RSA', 'ECDSA', 'DSA', 'ED25519', 'ED448', 'ECDH', 'X25519')
REPLACEMENTS = {
    'RSA': 'ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) for signatures',
    'DSA': 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)',
    'ECDSA': 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)',
    'ED25519': 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)',
    'ED448': 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)',
    'EC': 'ML-KEM (FIPS 203) or ML-DSA (FIPS 204), depending on the use',
    'ECDH': 'ML-KEM (FIPS 203), ideally hybrid with X25519',
    'ECDHE': 'ML-KEM (FIPS 203), ideally hybrid with X25519',
    'X25519': 'ML-KEM (FIPS 203), ideally hybrid with X25519',
    'MD5': 'SHA-256 or SHA-3',
    'SHA-1': 'SHA-256 or SHA-3',
    'RC4': 'AES-GCM or ChaCha20-Poly1305',
    'DES / 3DES': 'AES-256-GCM',
}


def _slug(text):
    return ''.join(ch if ch.isalnum() or ch in '-.' else '-' for ch in text.lower())


def _iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value else None


def _is_quantum(upper):
    return upper == 'EC' or any(word in upper for word in QUANTUM_WORDS)


def _classical_level(upper, size):
    # Approximate classical security in bits, from NIST SP 800-57
    if not size:
        return None
    if upper in ('RSA', 'DSA'):
        for bits, level in ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)):
            if size >= bits:
                return level
        return None
    if upper in ('ECDSA', 'EC', 'ECDH', 'ECDHE'):
        for bits, level in ((512, 256), (384, 192), (256, 128), (224, 112), (160, 80)):
            if size >= bits:
                return level
    return None


def _algorithm(registry, name, size=None, curve=None, location=None, primitive=None):
    # Returns the bom-ref of an algorithm component and creates it on first use
    label = f'{name}-{size}' if size else name
    ref = 'crypto/algorithm/' + _slug(label + ('-' + curve if curve else ''))
    upper = name.upper()
    if ref not in registry:
        kind = primitive or PRIMITIVES.get(upper, 'other')
        properties = {'primitive': kind}
        if size:
            properties['parameterSetIdentifier'] = str(size)
        if curve:
            properties['curve'] = curve
        level = _classical_level(upper, size)
        if level is not None:
            properties['classicalSecurityLevel'] = level
        extra = []
        quantum = _is_quantum(upper)
        if quantum:
            properties['nistQuantumSecurityLevel'] = 0
            extra.append({'name': 'cryptolens:quantum-vulnerable', 'value': 'true'})
        replacement = REPLACEMENTS.get(upper)
        if replacement is None and quantum and kind == 'signature':
            replacement = REPLACEMENTS['ECDSA']
        if replacement:
            extra.append({'name': 'cryptolens:recommended-replacement', 'value': replacement})
        component = {
            'type': 'cryptographic-asset',
            'bom-ref': ref,
            'name': label,
            'cryptoProperties': {'assetType': 'algorithm', 'algorithmProperties': properties},
        }
        if extra:
            component['properties'] = extra
        registry[ref] = component
    if location:
        registry[ref].setdefault('properties', []).append(
            {'name': 'cryptolens:location', 'value': location}
        )
    return ref


def _certificate(registry, asset):
    raw, asset_id = asset['raw'], asset['id']
    key_ref = _algorithm(registry, asset['algorithm'] or 'unknown', asset['key_size'], raw.get('curve'))
    material_props = {'type': 'public-key', 'algorithmRef': key_ref}
    if asset['key_size']:
        material_props['size'] = asset['key_size']
    material = {
        'type': 'cryptographic-asset',
        'bom-ref': f'crypto/key/asset-{asset_id}-public',
        'name': 'Public key of the certificate',
        'cryptoProperties': {
            'assetType': 'related-crypto-material',
            'relatedCryptoMaterialProperties': material_props,
        },
    }
    props = {
        'subjectName': raw.get('subject') or 'unknown',
        'issuerName': raw.get('issuer') or 'unknown',
        'certificateFormat': 'X.509',
        'subjectPublicKeyRef': material['bom-ref'],
    }
    if asset['not_before']:
        props['notValidBefore'] = _iso(asset['not_before'])
    if asset['not_after']:
        props['notValidAfter'] = _iso(asset['not_after'])
    signature = raw.get('signature_algorithm')
    if signature:
        props['signatureAlgorithmRef'] = _algorithm(registry, signature, primitive='signature')
    certificate = {
        'type': 'cryptographic-asset',
        'bom-ref': f'crypto/certificate/asset-{asset_id}',
        'name': raw.get('subject') or 'certificate',
        'cryptoProperties': {'assetType': 'certificate', 'certificateProperties': props},
        'properties': [{'name': 'cryptolens:location', 'value': asset['location']}],
    }
    return [material, certificate]


def _protocol(asset):
    raw, name = asset['raw'], asset['algorithm'] or ''
    if raw.get('status') != 'supported':
        return []
    version = name.replace('TLSv', '')
    protocol = {'type': 'tls', 'version': version}
    if raw.get('cipher'):
        protocol['cipherSuites'] = [{'name': raw['cipher']}]
    component = {
        'type': 'cryptographic-asset',
        'bom-ref': 'crypto/protocol/tls-' + version,
        'name': name,
        'cryptoProperties': {'assetType': 'protocol', 'protocolProperties': protocol},
    }
    if name in ('TLSv1.0', 'TLSv1.1'):
        component['properties'] = [{'name': 'cryptolens:status', 'value': 'obsolete (RFC 8996)'}]
    return [component]


def _key_file(registry, asset):
    # Only facts about the key are recorded, never the key itself
    raw, asset_id, algorithm = asset['raw'], asset['id'], asset['algorithm']
    material = {'type': 'private-key' if asset['asset_type'] == 'private_key' else 'public-key'}
    if algorithm:
        material['algorithmRef'] = _algorithm(registry, algorithm, asset['key_size'], raw.get('curve'))
    if asset['key_size']:
        material['size'] = asset['key_size']
    properties = [{'name': 'cryptolens:location', 'value': asset['location']}]
    if asset['asset_type'] == 'private_key':
        encrypted = str(bool(raw.get('encrypted'))).lower()
        properties.append({'name': 'cryptolens:encrypted', 'value': encrypted})
    return [{
        'type': 'cryptographic-asset',
        'bom-ref': f'crypto/key/asset-{asset_id}',
        'name': material['type'] + ' file',
        'cryptoProperties': {
            'assetType': 'related-crypto-material',
            'relatedCryptoMaterialProperties': material,
        },
        'properties': properties,
    }]


def build_cbom(scan, assets):
    registry = {}
    others = []
    for asset in assets:
        kind = asset['asset_type']
        if kind == 'certificate':
            others.extend(_certificate(registry, asset))
        elif kind == 'protocol':
            others.extend(_protocol(asset))
        elif kind in ('private_key', 'public_key'):
            others.extend(_key_file(registry, asset))
        elif kind == 'code_match' and (asset['algorithm'] or '').upper() in PRIMITIVES:
            _algorithm(registry, asset['algorithm'], location=asset['location'])
    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
        'version': 1,
        'metadata': {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'tools': {'components': [TOOL]},
            'component': {'type': 'application', 'bom-ref': 'cryptolens-target', 'name': scan.target},
        },
        'components': list(registry.values()) + others,
    }


def validate_cbom(document):
    # Returns (valid, message). valid is None when the validator is not installed.
    try:
        from cyclonedx.exception import MissingOptionalDependencyException
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError as exc:
        return None, 'cyclonedx-python-lib is not installed: ' + str(exc)
    try:
        error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(document))
    except MissingOptionalDependencyException as exc:
        return None, 'The validation extra is missing: ' + str(exc)
    if error is None:
        return True, 'The CBOM is valid CycloneDX 1.6'
    return False, repr(error)[:2000]