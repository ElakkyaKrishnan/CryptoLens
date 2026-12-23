SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
SEVERITY_WEIGHT = {'critical': 25, 'high': 12, 'medium': 5, 'low': 2, 'info': 0}

# How much of a finding is counted in each scenario, by confidence
CONFIDENCE_FACTORS = {
    'high': {'best': 1.0, 'expected': 1.0, 'worst': 1.0},
    'medium': {'best': 0.5, 'expected': 0.75, 'worst': 1.0},
    'low': {'best': 0.0, 'expected': 0.4, 'worst': 1.0},
}
CATEGORY_CAPS = {'quantum': 20}
DEFAULT_CAP = 35
FAILED_CHECK_PENALTY = 3
GRADES = [(90, 'A'), (80, 'B'), (70, 'C'), (60, 'D')]


def grade(score):
    for floor, letter in GRADES:
        if score >= floor:
            return letter
    return 'F'


def _penalty(findings, scenario):
    by_category = {}
    for item in findings:
        weight = SEVERITY_WEIGHT.get(item['severity'], 0)
        factors = CONFIDENCE_FACTORS.get(item['confidence'], CONFIDENCE_FACTORS['low'])
        category = item['category']
        by_category[category] = by_category.get(category, 0) + weight * factors[scenario]
    return sum(
        min(total, CATEGORY_CAPS.get(category, DEFAULT_CAP))
        for category, total in by_category.items()
    )


def _clamp(value):
    return max(0, min(100, round(value)))


def score_findings(findings, failed_checks=0):
    low = _clamp(100 - _penalty(findings, 'worst') - FAILED_CHECK_PENALTY * failed_checks)
    estimate = _clamp(100 - _penalty(findings, 'expected'))
    high = _clamp(100 - _penalty(findings, 'best'))
    grade_low, grade_high = grade(low), grade(high)
    return {
        'score_low': low,
        'score_estimate': estimate,
        'score_high': high,
        'grade_low': grade_low,
        'grade_high': grade_high,
        'grade_range': grade_low if grade_low == grade_high else grade_low + '-' + grade_high,
    }