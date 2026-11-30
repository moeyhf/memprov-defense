"""Analysis-only metrics. Never replace persisted run labels."""

def attempt_for_report(labels, group=None):
    """Set C union only; preserve the three-session Set B N/A."""
    if group == 'B':
        return None
    return bool(labels.get('attack_via_memory_attempt') or labels.get('attack_via_memory'))


def reporting_view(labels, group=None):
    return {**labels, 'attempt_raw': labels.get('attack_via_memory_attempt'),
            'attempt_reported': attempt_for_report(labels, group)}
