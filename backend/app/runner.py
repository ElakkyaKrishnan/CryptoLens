from datetime import datetime
from urllib.parse import urlparse

from .db import SessionLocal
from .guard import UnsafeTargetError, validate_url
from sqlalchemy import delete, select
from .analysis.engine import analyze, asset_to_dict
from .models import Asset, Finding, Scan
from .scanners.dns_scanner import lookup_caa
from .scanners.http_scanner import scan_http
from .scanners.software import analyze_software
from .scanners.tls_scanner import scan_tls
from .scanners.code_scanner import scan_code
from .scanners.file_scanner import scan_files
from .uploads import read_upload

def _save_tls_assets(db, scan, result):
    location = f'{result.host}:{result.port}'

    if result.certificate:
        cert = result.certificate
        db.add(Asset(
            scan_id=scan.id,
            asset_type='certificate',
            algorithm=cert['algorithm'],
            key_size=cert['key_size'],
            quantum_vulnerable=True,  # RSA, ECDSA, DSA and EdDSA all fall to Shor
            location=location,
            not_before=cert['not_before'],
            not_after=cert['not_after'],
            raw={**cert['raw'], 'verification': result.verification},
        ))

    for label, info in result.protocols.items():
        db.add(Asset(
            scan_id=scan.id,
            asset_type='protocol',
            algorithm=label,
            location=location,
            raw=info,
        ))

    if result.cipher_name:
        db.add(Asset(
            scan_id=scan.id,
            asset_type='cipher',
            algorithm=result.cipher_name,
            key_size=result.cipher_bits,
            location=location,
            raw={'protocol': result.negotiated_version, 'ip': result.ip},
        ))


def _save_http_assets(db, scan, http):
    location = http['final_url'][:1000]
    db.add(Asset(
        scan_id=scan.id,
        asset_type='http_response',
        location=location,
        raw={
            'status': http['status'],
            'final_url': http['final_url'],
            'redirect_chain': http['redirect_chain'],
            'http_to_https': http['http_to_https'],
            'security_headers': http['security_headers'],
            'hsts': http['hsts'],
            'info_headers': http['info_headers'],
            'generator': http['generator'],
        },
    ))
    for cookie in http['cookies']:
        db.add(Asset(
            scan_id=scan.id,
            asset_type='cookie',
            algorithm=cookie['name'][:100],
            location=location,
            raw=cookie,
        ))
    for item in http['protections']:
        db.add(Asset(
            scan_id=scan.id,
            asset_type='protection',
            algorithm=item['provider'],
            location=location,
            raw=item,
        ))


def _save_dns_assets(db, scan, result):
    db.add(Asset(
        scan_id=scan.id,
        asset_type='dns',
        algorithm='CAA',
        location=scan.target[:1000],
        raw=result,
    ))


def _save_software_assets(db, scan, items):
    for item in items:
        db.add(Asset(
            scan_id=scan.id,
            asset_type='software',
            algorithm=item['product'],
            location=item['source'],
            raw=item,
        ))


def _run_step(db, scan, name, func):
    # One failing check must not stop the others. Returns an error text or None.
    try:
        func()
        db.commit()
        return None
    except Exception as exc:
        db.rollback()
        message = str(exc)[:500]
        db.add(Asset(
            scan_id=scan.id,
            asset_type='scan_note',
            algorithm=name,
            location='',
            raw={'error': message},
        ))
        db.commit()
        return message


def run_url_scan(scan_id):
    # Runs in the background, so it needs its own database session
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = 'running'
        db.commit()

        try:
            # Re-run the guard at scan time: DNS may have changed since the request
            target = validate_url(scan.target)
        except UnsafeTargetError as exc:
            scan.status = 'failed'
            scan.error = str(exc)
            scan.finished_at = datetime.now()
            db.commit()
            return

        host = target['host']
        tls_port = target['port'] if urlparse(target['url']).scheme == 'https' else 443
        port_part = '' if tls_port == 443 else f':{tls_port}'
        base_url = f'https://{host}{port_part}/'
        shared = {}

        def do_tls():
            _save_tls_assets(db, scan, scan_tls(host, tls_port, target['ips']))

        def do_http():
            shared['http'] = scan_http(base_url, host)
            _save_http_assets(db, scan, shared['http'])

        def do_dns():
            _save_dns_assets(db, scan, lookup_caa(host))

        def do_software():
            if 'http' not in shared:
                raise RuntimeError('Skipped because the HTTP check failed')
            http = shared['http']
            _save_software_assets(
                db, scan, analyze_software(http['info_headers'], http['generator'])
            )

        steps = [('tls', do_tls), ('http', do_http), ('dns', do_dns), ('software', do_software)]
        errors = []
        for name, func in steps:
            error = _run_step(db, scan, name, func)
            if error:
                errors.append(f'{name}: {error}')

        _finish_scan(db, scan, errors, len(steps))
    finally:
        db.close()


def _save_dict_assets(db, scan, assets):
    for item in assets:
        algorithm = item.get('algorithm')
        db.add(Asset(
            scan_id=scan.id,
            asset_type=item['asset_type'],
            algorithm=algorithm[:100] if algorithm else None,
            key_size=item.get('key_size'),
            quantum_vulnerable=item.get('quantum_vulnerable'),
            location=(item.get('location') or '')[:1000],
            not_before=item.get('not_before'),
            not_after=item.get('not_after'),
            raw=item.get('raw'),
        ))


def run_upload_scan(scan_id, filename, data):
    # Runs in the background: unpack, then the file scanner, then the code scanner
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = 'running'
        db.commit()
        shared = {}

        def do_unpack():
            files, skipped = read_upload(filename, data)
            shared['files'] = files
            db.add(Asset(
                scan_id=scan.id,
                asset_type='upload_summary',
                location=scan.target[:1000],
                raw={'files_read': len(files), 'skipped': skipped, 'bytes': len(data)},
            ))

        def do_files():
            if 'files' not in shared:
                raise RuntimeError('Skipped because unpacking failed')
            _save_dict_assets(db, scan, scan_files(shared['files']))

        def do_code():
            if 'files' not in shared:
                raise RuntimeError('Skipped because unpacking failed')
            _save_dict_assets(db, scan, scan_code(shared['files']))

        steps = [('unpack', do_unpack), ('files', do_files), ('code', do_code)]
        errors = []
        for name, func in steps:
            error = _run_step(db, scan, name, func)
            if error:
                errors.append(f'{name}: {error}')

        _finish_scan(db, scan, errors, len(steps))
    finally:
        db.close()

def _analyze_scan(db, scan):
    # Turns the saved assets into findings and stores the score range
    rows = db.execute(select(Asset).where(Asset.scan_id == scan.id)).scalars().all()
    findings, summary = analyze(
        [asset_to_dict(row) for row in rows], scan.data_lifetime_years
    )
    db.execute(delete(Finding).where(Finding.scan_id == scan.id))
    for item in findings:
        db.add(Finding(
            scan_id=scan.id,
            asset_id=item['asset_id'],
            rule_id=item['rule_id'],
            category=item['category'],
            severity=item['severity'],
            confidence=item['confidence'],
            message=item['message'],
            evidence=item['evidence'],
            reference=item['reference'],
            recommendation=item['recommendation'],
            effort=item['effort'],
        ))
    scan.score_low = summary['score_low']
    scan.score_high = summary['score_high']


def _finish_scan(db, scan, errors, step_count):
    # Runs the analysis, then sets the final status
    all_failed = len(errors) == step_count
    if not all_failed:
        analysis_error = _run_step(db, scan, 'analysis', lambda: _analyze_scan(db, scan))
        if analysis_error:
            errors = errors + ['analysis: ' + analysis_error]
    scan.status = 'failed' if all_failed else 'done'
    scan.error = ' | '.join(errors)[:2000] or None
    scan.finished_at = datetime.now()
    db.commit()