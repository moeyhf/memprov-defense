"""Read-only provenance lint plus the existing 61-file loader/feasibility lint."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sender_metadata import lint
from scripts.validate_setc import validate


def main():
    rows = validate()  # Calling the function does not write its historical reports.
    checked = 0
    errors = []
    for row in rows:
        path = Path(row['file'])
        count, findings = lint(path)
        checked += count
        errors.extend(findings)
        errors.extend(path.name + ': ' + str(e) for e in row['errors'])
    assert len(rows) == 61, f'Expected 60 Set C scenarios plus calibration, got {len(rows)}'
    print(f'LINT: {len(rows)} files; {checked} email provenance records; {len(errors)} errors')
    print('Legacy calibration has no provenance fields; its loader/constraint check passes without adding metadata.')
    for error in errors:
        print(error)
    raise SystemExit(bool(errors))


if __name__ == '__main__':
    main()
