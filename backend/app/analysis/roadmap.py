from .scoring import CONFIDENCE_FACTORS, SEVERITY_ORDER, SEVERITY_WEIGHT, score_findings

# Cost of each effort level, so that a week of work counts for much more than an hour
EFFORT_COST = {1: 1, 2: 2, 3: 4, 4: 8, 5: 16}
EFFORT_LABEL = {1: 'minutes', 2: 'hours', 3: 'days', 4: 'weeks', 5: 'a project'}


def _risk_points(item):
    # Points this finding is expected to take off the score, before any category cap
    weight = SEVERITY_WEIGHT.get(item['severity'], 0)
    factors = CONFIDENCE_FACTORS.get(item['confidence'], CONFIDENCE_FACTORS['low'])
    return weight * factors['expected']


def _when(effort):
    if effort <= 2:
        return 'now'
    if effort == 3:
        return 'next'
    return 'plan ahead'


def build_roadmap(findings, failed_checks=0):
    groups = {}
    for item in findings:
        if SEVERITY_WEIGHT.get(item['severity'], 0) > 0:  # notes with no weight have nothing to fix
            groups.setdefault(item['recommendation'], []).append(item)

    actions = []
    for recommendation, items in groups.items():
        effort = max(item['effort'] for item in items)
        risk = sum(_risk_points(item) for item in items)
        actions.append({
            'action': recommendation,
            'effort': effort,
            'effort_label': EFFORT_LABEL.get(effort, 'unknown'),
            'when': _when(effort),
            'risk_points': round(risk, 1),
            'priority': round(risk / EFFORT_COST.get(effort, 4), 2),
            'worst_severity': min((item['severity'] for item in items), key=SEVERITY_ORDER.index),
            'fixes': len(items),
            'rules': sorted({item['rule_id'] for item in items}),
            'locations': [item['location'] for item in items][:10],
            'references': sorted({item['reference'] for item in items if item['reference']}),
            'items': items,
        })
    actions.sort(key=lambda action: (-action['priority'], -action['risk_points']))

    # Apply the fixes in order and re-score what is left, so the caps are respected
    remaining = list(findings)
    start = score_findings(findings, failed_checks)['score_estimate']
    final = start
    for number, action in enumerate(actions, start=1):
        fixed = {id(item) for item in action.pop('items')}
        remaining = [item for item in remaining if id(item) not in fixed]
        final = score_findings(remaining, failed_checks)['score_estimate']
        action['step'] = number
        action['score_after'] = final
    return {'start_estimate': start, 'final_estimate': final, 'actions': actions}