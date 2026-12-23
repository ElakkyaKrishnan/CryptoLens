import socket
import ssl
import warnings
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

TIMEOUT = 10

PROTOCOLS = [
    ('TLSv1.0', ssl.TLSVersion.TLSv1),
    ('TLSv1.1', ssl.TLSVersion.TLSv1_1),
    ('TLSv1.2', ssl.TLSVersion.TLSv1_2),
    ('TLSv1.3', ssl.TLSVersion.TLSv1_3),
]
LEGACY = {ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1}

# Error texts that mean OUR Python/OpenSSL refused, not the server
LOCAL_REFUSAL = (
    'NO_PROTOCOLS_AVAILABLE',
    'NO PROTOCOLS AVAILABLE',
    'UNSUPPORTED_PROTOCOL',
    'UNSUPPORTED PROTOCOL',
)


class TLSScanError(Exception):
    # Raised when no TLS connection could be made at all
    pass


@dataclass
class TLSResult:
    host: str
    port: int
    ip: str
    negotiated_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    protocols: dict
    certificate: dict | None
    verification: dict


def _context(version, legacy):
    # Unverified client locked to exactly one TLS version
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        ctx.set_ciphers('ALL:@SECLEVEL=0')
    ctx.minimum_version = version
    ctx.maximum_version = version
    return ctx


def _handshake(ip, port, host, ctx):
    # Connect to the approved IP, send the host name as SNI
    with socket.create_connection((ip, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return {
                'version': ssock.version(),
                'cipher': ssock.cipher(),
                'der': ssock.getpeercert(binary_form=True),
            }


def _try_protocol(ip, port, host, version):
    # Returns (status, detail, handshake info or None)
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', DeprecationWarning)
        try:
            ctx = _context(version, version in LEGACY)
            return 'supported', '', _handshake(ip, port, host, ctx)
        except TimeoutError:
            return 'unknown', 'timed out', None
        except ssl.SSLError as exc:
            text = str(exc).upper()
            if any(marker in text for marker in LOCAL_REFUSAL):
                return 'untestable', 'this Python/OpenSSL build cannot speak this version', None
            return 'not_supported', str(exc), None
        except ValueError as exc:
            return 'untestable', str(exc), None
        except OSError as exc:
            return 'not_supported', str(exc), None

def _verify(ip, port, host):
    # Would a normal browser trust this certificate? Retry once on network errors.
    reason = ''
    for _attempt in range(2):
        try:
            _handshake(ip, port, host, ssl.create_default_context())
            return {'ok': True, 'reason': 'Chain and host name verified'}
        except ssl.SSLCertVerificationError as exc:
            return {'ok': False, 'reason': exc.verify_message or str(exc)}
        except ssl.SSLError as exc:
            text = str(exc).upper()
            if 'TIMED OUT' in text:
                return 'unknown', 'timed out', None
            if any(marker in text for marker in LOCAL_REFUSAL):
                return 'untestable', 'this Python/OpenSSL build cannot speak this version', None
            return 'not_supported', str(exc), None
        
    return {'ok': None, 'reason': reason}

def parse_certificate(der):
    cert = x509.load_der_x509_certificate(der)
    pub = cert.public_key()
    curve = None
    if isinstance(pub, rsa.RSAPublicKey):
        algorithm, key_size = 'RSA', pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        algorithm, key_size, curve = 'ECDSA', pub.curve.key_size, pub.curve.name
    elif isinstance(pub, dsa.DSAPublicKey):
        algorithm, key_size = 'DSA', pub.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        algorithm, key_size = 'Ed25519', 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        algorithm, key_size = 'Ed448', 456
    else:
        algorithm, key_size = type(pub).__name__, None

    try:
        hash_alg = cert.signature_hash_algorithm
        sig_hash = hash_alg.name if hash_alg else None
    except UnsupportedAlgorithm:
        sig_hash = None

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []

    oid = cert.signature_algorithm_oid
    return {
        'algorithm': algorithm,
        'key_size': key_size,
        'not_before': cert.not_valid_before_utc.replace(tzinfo=None),
        'not_after': cert.not_valid_after_utc.replace(tzinfo=None),
        'raw': {
            'subject': cert.subject.rfc4514_string(),
            'issuer': cert.issuer.rfc4514_string(),
            'self_signed': cert.subject == cert.issuer,
            'curve': curve,
            'signature_algorithm': getattr(oid, '_name', oid.dotted_string),
            'signature_hash': sig_hash,
            'serial': format(cert.serial_number, 'x'),
            'dns_names': dns_names[:50],
        },
    }


def scan_tls(host, port, ips):
    ip = ips[0]
    protocols = {}
    best = None
    last_error = ''

    for label, version in PROTOCOLS:
        status, detail, info = _try_protocol(ip, port, host, version)
        protocols[label] = {
            'status': status,
            'detail': detail[:300],
            'cipher': info['cipher'][0] if info and info['cipher'] else None,
        }
        if status == 'supported':
            best = info  # the loop goes from oldest to newest, so this ends as the best
        elif detail:
            last_error = detail

    if best is None:
        raise TLSScanError(
            f'Could not complete a TLS handshake with {host}:{port}. {last_error[:300]}'
        )

    cipher = best['cipher']
    return TLSResult(
        host=host,
        port=port,
        ip=ip,
        negotiated_version=best['version'],
        cipher_name=cipher[0] if cipher else None,
        cipher_bits=cipher[2] if cipher else None,
        protocols=protocols,
        certificate=parse_certificate(best['der']) if best['der'] else None,
        verification=_verify(ip, port, host),
    )