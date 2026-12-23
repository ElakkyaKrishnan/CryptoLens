# Assumptions for the quantum risk model. They are estimates, not facts:
# experts disagree about when a quantum computer will break today's public-key
# cryptography, so every report states the numbers it used.
QUANTUM_HORIZON_YEARS = 15
MIGRATION_YEARS = 3


def gap_years(shelf_life_years):
    # Positive means the data is still secret after the quantum computer arrives
    return shelf_life_years + MIGRATION_YEARS - QUANTUM_HORIZON_YEARS


def key_exchange_severity(shelf_life_years):
    gap = gap_years(shelf_life_years)
    if gap > 5:
        return 'high'
    if gap > 0:
        return 'medium'
    return 'low'


def describe(shelf_life_years):
    return {
        'shelf_life_years': shelf_life_years,
        'migration_years': MIGRATION_YEARS,
        'horizon_years': QUANTUM_HORIZON_YEARS,
        'gap_years': gap_years(shelf_life_years),
        'key_exchange_level': key_exchange_severity(shelf_life_years),
    }