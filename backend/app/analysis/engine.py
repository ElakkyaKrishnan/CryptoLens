from datetime import datetime, timezone

from .quantum import describe
from .rules import RULES
from .scoring import SEVERITY_ORDER, score_findings


def asset_to_dict(asset):
    # Rules work on plain dictionaries, so they can be tested without a database
    return {
        'id': asset.id,
        'asset_type': asset.asset_type,
        'algorithm': asset.algorithm,
        'key_size': asset.key_size,
        'quantum_vulnerable': asset.quantum_vulnerable,
        'location': asset.location or '',
        'not_before': asset.not_before,
        'not_after': asset.not_after,
        'raw': asset.raw or {},
    }


def analyze(assets, lifetime_years, now=None):
    # Pure function: assets in, findings and a summary out. Nothing is saved here.
    ctx = {
        'now': now or datetime.now(timezone.utc).replace(tzinfo=None),
        'lifetime': lifetime_years,
    }
    findings = []
    failed_checks = 0
    for asset in assets:
        if asset['asset_type'] == 'scan_note':
            failed_checks += 1
        for rule in RULES.get(asset['asset_type'], []):
            for item in rule(asset, ctx):
                item['asset_id'] = asset['id']
                item['location'] = asset['location']
                findings.append(item)

    findings.sort(key=lambda item: (SEVERITY_ORDER.index(item['severity']), item['rule_id']))
    counts = {}
    for item in findings:
        counts[item['severity']] = counts.get(item['severity'], 0) + 1

    summary = score_findings(findings, failed_checks)
    summary.update({
        'data_lifetime_years': lifetime_years,
        'finding_counts': counts,
        'failed_checks': failed_checks,
        'quantum': describe(lifetime_years),
    })
    return findings, summary