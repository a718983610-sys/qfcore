"""Validate a local three-phase OS observation. No remote or product operations."""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

PHASES = ('before', 'removed', 'restored')

def validate(records, candidate):
    if not re.fullmatch(r'[0-9a-f]{40}', candidate) or len(records) != 3:
        raise ValueError('expected a pinned commit and exactly three observations')
    times, shapes = [], []
    for expected, doc in zip(PHASES, records):
        if (not isinstance(doc, dict) or type(doc.get('schema')) is not int or doc.get('schema') != 1 or
            doc.get('kind') != 'operator-os-observation' or doc.get('candidate') != candidate or
            doc.get('phase') != expected or doc.get('coordinate_units') != 'WinForms process bounds'):
            raise ValueError('schema, phase, measurement method or candidate mismatch')
        stamp = datetime.fromisoformat(doc['utc'].replace('Z', '+00:00'))
        if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
            raise ValueError('expected UTC timestamp')
        times.append(stamp)
        rows = doc.get('screens')
        if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
            raise ValueError('invalid screen count')
        layout = []
        for r in rows:
            if (not isinstance(r, dict) or set(r) != {'x','y','w','h','primary'} or
                any(type(r[k]) is not int for k in ('x','y','w','h')) or
                r['w'] <= 0 or r['h'] <= 0 or type(r['primary']) is not bool):
                raise ValueError('invalid screen shape')
            layout.append((r['x'],r['y'],r['w'],r['h'],r['primary']))
        if sum(r[4] for r in layout) != 1 or len(set(r[:4] for r in layout)) != len(layout):
            raise ValueError('expected one primary screen and distinct extended bounds')
        shapes.append(sorted(layout))
    a,b,c = shapes
    if not times[0] < times[1] < times[2]:
        raise ValueError('timestamps not strictly increasing')
    if len(a) < 2 or len(b) != len(a)-1 or a != c:
        raise ValueError('expected one display removed then baseline layout restored')
    if [r for r in a if r[4]] != [r for r in b if r[4]] or not set(b).issubset(a):
        raise ValueError('remaining topology changed; repeat controlled non-primary removal')
    return [len(a),len(b),len(c)]

if __name__ == '__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--candidate',required=True)
    ap.add_argument('observations',nargs=3,type=Path)
    args=ap.parse_args()
    try:
        records=[json.loads(p.read_text(encoding='utf-8-sig')) for p in args.observations]
        print('OS observation matches expected topology:',validate(records,args.candidate))
        print('Not proof of physical intervention, product display handling or visual quality.')
    except (OSError,KeyError,TypeError,ValueError,AttributeError) as e:
        ap.exit(1,f'Incomplete or inconsistent evidence: {e}\n')
