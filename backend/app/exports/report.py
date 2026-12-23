import html
from datetime import datetime

CSS = (
    'body{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}'
    'table{border-collapse:collapse;width:100%;margin:1rem 0}'
    'th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top;font-size:14px}'
    'th{background:#f2f2f2}'
    '.box{border:1px solid #ccc;border-radius:6px;padding:4px 16px;margin:1rem 0}'
    '.critical{background:#f8d7da}.high{background:#fde2cf}.medium{background:#fff3cd}'
    '.low{background:#e2f0d9}.info{background:#e7eef7}'
    '@media print{body{margin:0}}'
)


def _e(value):
    return html.escape('' if value is None else str(value))


def build_report_html(scan, summary, findings, roadmap):
    quantum = summary['quantum']
    counts = ', '.join(f'{number} {name}' for name, number in summary['finding_counts'].items())
    created = datetime.now().strftime('%Y-%m-%d %H:%M')

    steps = []
    for action in roadmap['actions']:
        steps.append('<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>'.format(
            _e(action['step']), _e(action['action']), _e(action['effort_label']),
            _e(action['when']), _e(action['risk_points']), _e(action['score_after']),
        ))

    rows = []
    for item in findings:
        rows.append('<tr class={}><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>'.format(
            _e(item['severity']), _e(item['severity']), _e(item['confidence']),
            _e(item['message']), _e(item['evidence']), _e(item['recommendation']),
        ))

    parts = [
        '<!doctype html><html><head><meta charset=utf-8><title>CryptoLens report</title>',
        '<style>' + CSS + '</style></head><body>',
        '<h1>CryptoLens report</h1>',
        '<p><b>Target:</b> {} &middot; <b>Type:</b> {} &middot; <b>Created:</b> {}</p>'.format(
            _e(scan['target']), _e(scan['type']), _e(created)),
        '<div class=box><h2>Score {} to {} (estimate {}, grade {})</h2>'.format(
            _e(summary['score_low']), _e(summary['score_high']),
            _e(summary['score_estimate']), _e(summary['grade_range'])),
        '<p>Findings: {}. Checks that failed: {}.</p>'.format(
            _e(counts or 'none'), _e(summary['failed_checks'])),
        '<p>The range is wider when findings are less certain or when a check could not run.</p></div>',
        '<div class=box><h2>Quantum risk assumptions</h2>',
        '<p>Your data must stay secret for {} years. Assumed migration time: {} years. '
        'Assumed years until a quantum computer can break today public-key cryptography: {}. '
        'Gap: {} years, so the key exchange risk is {}.</p></div>'.format(
            _e(quantum['shelf_life_years']), _e(quantum['migration_years']),
            _e(quantum['horizon_years']), _e(quantum['gap_years']),
            _e(quantum['key_exchange_level'])),
        '<h2>Roadmap</h2><p>Estimated score now: {}. After the last step below it would be {}.</p>'.format(
            _e(roadmap['start_estimate']), _e(roadmap['final_estimate'])),
        '<table><tr><th>Step</th><th>Fix</th><th>Effort</th><th>When</th>'
        '<th>Risk points</th><th>Estimated score after</th></tr>',
        ''.join(steps),
        '</table>',
        '<h2>Findings</h2>',
        '<table><tr><th>Severity</th><th>Confidence</th><th>Finding</th>'
        '<th>Evidence</th><th>Recommendation</th></tr>',
        ''.join(rows),
        '</table>',
        '<p><small>Findings based on version banners are potential, not confirmed. '
        'To save this page as a PDF, use the browser print dialog.</small></p></body></html>',
    ]
    return ''.join(parts)