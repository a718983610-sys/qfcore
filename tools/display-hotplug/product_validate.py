"""Check a three-phase product display observation.

Topology agreement is not physical hotplug evidence. `physical_hotplug`
is an operator flag. This tool does not see connectors, screens, or
device names. A false flag stays NOT_RUN even when the topology checks
pass. Simulated enumerations must not be submitted with the flag set.
"""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

PHASES = ('before', 'removed', 'restored')
DOC_KEYS = {
    'schema', 'kind', 'candidate', 'phase', 'utc', 'coordinate_units',
    'physical_hotplug', 'generation', 'selected', 'fallback_to_primary', 'displays',
}
DISPLAY_KEYS = {'id', 'x', 'y', 'w', 'h', 'primary', 'scale_num', 'scale_den'}


def _int(value, name):
    if type(value) is not int:
        raise ValueError(f'{name} must be an integer')
    return value


def _shape(row):
    if not isinstance(row, dict) or set(row) != DISPLAY_KEYS:
        raise ValueError('invalid display shape')
    for key in ('id', 'x', 'y', 'w', 'h', 'scale_num', 'scale_den'):
        _int(row[key], key)
    if row['id'] < 0 or row['w'] <= 0 or row['h'] <= 0 or row['scale_num'] <= 0 or row['scale_den'] <= 0:
        raise ValueError('invalid display geometry')
    if type(row['primary']) is not bool:
        raise ValueError('primary must be a boolean')
    return (row['id'], row['x'], row['y'], row['w'], row['h'], row['primary'], row['scale_num'], row['scale_den'])


def _load_phase(doc, expected, candidate):
    if (not isinstance(doc, dict) or set(doc) != DOC_KEYS or type(doc.get('schema')) is not int
            or doc['schema'] != 1 or doc['kind'] != 'product-display-observation'
            or doc['candidate'] != candidate or doc['phase'] != expected
            or doc['coordinate_units'] != 'physical-pixels'
            or type(doc['physical_hotplug']) is not bool
            or type(doc['fallback_to_primary']) is not bool):
        raise ValueError('schema, phase, measurement method or candidate mismatch')
    stamp = datetime.fromisoformat(doc['utc'].replace('Z', '+00:00'))
    if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
        raise ValueError('expected UTC timestamp')
    generation = _int(doc['generation'], 'generation')
    if generation < 1:
        raise ValueError('generation starts at 1')
    rows = doc['displays']
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise ValueError('invalid screen count')
    displays = [_shape(row) for row in rows]
    if sum(1 for row in displays if row[5]) != 1:
        raise ValueError('expected exactly one primary')
    if len({row[0] for row in displays}) != len(displays):
        raise ValueError('duplicate display id')
    if len({row[1:5] for row in displays}) != len(displays):
        raise ValueError('duplicate display bounds')
    selected = doc['selected']
    if not isinstance(selected, list) or any(type(item) is not int or item < 0 for item in selected):
        raise ValueError('invalid selection')
    if len(set(selected)) != len(selected):
        raise ValueError('duplicate selection')
    ids = {row[0] for row in displays}
    if any(item not in ids for item in selected):
        raise ValueError('selection names a display that is not in the snapshot')
    return {
        'utc': stamp,
        'generation': generation,
        'physical_hotplug': doc['physical_hotplug'],
        'fallback': doc['fallback_to_primary'],
        'displays': displays,
        'selected': selected,
    }


def _by_id(displays):
    return {row[0]: row for row in displays}


def _primary(displays):
    return next(row for row in displays if row[5])


def validate(records, candidate):
    if not re.fullmatch(r'[0-9a-f]{40}', candidate) or len(records) != 3:
        raise ValueError('expected a pinned commit and exactly three observations')
    phases = [_load_phase(doc, expected, candidate) for expected, doc in zip(PHASES, records)]
    flags = {phase['physical_hotplug'] for phase in phases}
    if len(flags) != 1:
        raise ValueError('physical_hotplug must be the same on every phase')
    if not (phases[0]['utc'] < phases[1]['utc'] < phases[2]['utc']):
        raise ValueError('timestamps not strictly increasing')
    if not (phases[0]['generation'] < phases[1]['generation'] < phases[2]['generation']):
        raise ValueError('generations not strictly increasing')
    before, removed, restored = phases
    if len(before['displays']) < 2 or len(removed['displays']) != len(before['displays']) - 1:
        raise ValueError('expected one non-primary display to disappear')
    if len(restored['displays']) != len(before['displays']):
        raise ValueError('expected the departed display to be replaced by one new display')
    before_ids = _by_id(before['displays'])
    removed_ids = _by_id(removed['displays'])
    restored_ids = _by_id(restored['displays'])
    primary = _primary(before['displays'])
    if _primary(removed['displays']) != primary or _primary(restored['displays']) != primary:
        raise ValueError('primary id or bounds changed')
    missing = [row for ident, row in before_ids.items() if ident not in removed_ids]
    if len(missing) != 1 or missing[0][0] == primary[0]:
        raise ValueError('expected exactly the non-primary display to disappear')
    retired = missing[0][0]
    for ident, row in removed_ids.items():
        if before_ids.get(ident) != row:
            raise ValueError('a remaining display changed identity or geometry')
    expected = [ident for ident in before['selected'] if ident != retired]
    if not before['selected']:
        if removed['fallback'] is not False or removed['selected']:
            raise ValueError('an empty selection must stay empty')
    elif not expected:
        if removed['fallback'] is not True or set(removed['selected']) != {primary[0]}:
            raise ValueError('empty selection must fall back to the original primary and say so')
    elif removed['fallback'] is not False or set(removed['selected']) != set(expected):
        raise ValueError('selection changed beyond invalidating the removed display')
    if retired in removed_ids or retired in restored_ids or retired in restored['selected']:
        raise ValueError('retired display id was reused')
    new_ids = [ident for ident in restored_ids if ident not in removed_ids]
    if len(new_ids) != 1:
        raise ValueError('restore must introduce exactly one new display id')
    if new_ids[0] in removed['selected'] or set(restored['selected']) != set(removed['selected']):
        raise ValueError('the new display was selected without a new operator selection')
    for ident, row in removed_ids.items():
        if restored_ids.get(ident) != row:
            raise ValueError('a display that stayed attached changed during restore')
    return {
        'counts': [len(before['displays']), len(removed['displays']), len(restored['displays'])],
        'retired_id': retired,
        'physical': 'ATTESTED' if flags == {True} else 'NOT_RUN',
    }


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--candidate', required=True)
    ap.add_argument('--require-physical', action='store_true')
    ap.add_argument('observations', nargs=3, type=Path)
    args = ap.parse_args()
    try:
        records = [json.loads(path.read_text(encoding='utf-8-sig')) for path in args.observations]
        result = validate(records, args.candidate)
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        ap.exit(1, f'Incomplete or inconsistent product observation: {exc}\n')
    print(
        'Product topology matches:',
        result['counts'],
        'retired display id',
        result['retired_id'],
        'is absent after restore.',
    )
    if result['physical'] == 'ATTESTED':
        print('Physical hotplug: ATTESTED (operator flag only; this tool did not observe the connector).')
    else:
        print('Physical hotplug: NOT_RUN')
        print('This result is not physical hotplug evidence.')
        if args.require_physical:
            ap.exit(2, 'Physical hotplug: NOT_RUN\n')
