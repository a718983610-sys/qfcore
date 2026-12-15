"""Synthetic checks for the product hotplug receipt. Not physical evidence."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from product_validate import validate

SHA = 'a' * 40
PRIMARY = dict(id=0, x=0, y=0, w=1920, h=1080, primary=True, scale_num=1, scale_den=1)
SECONDARY = dict(id=1, x=1920, y=0, w=1280, h=1024, primary=False, scale_num=3, scale_den=2)
RETURNED = dict(id=2, x=1920, y=0, w=1280, h=1024, primary=False, scale_num=3, scale_den=2)


def records(physical=False):
    phases = [
        ('before', [PRIMARY, SECONDARY], [0, 1], False, 1),
        ('removed', [PRIMARY], [0], False, 2),
        ('restored', [PRIMARY, RETURNED], [0], False, 3),
    ]
    docs = []
    for index, (phase, screens, selected, fallback, generation) in enumerate(phases):
        docs.append(dict(
            schema=1,
            kind='product-display-observation',
            candidate=SHA,
            phase=phase,
            utc=f'2026-12-15T00:00:0{index}+00:00',
            coordinate_units='physical-pixels',
            physical_hotplug=physical,
            generation=generation,
            selected=list(selected),
            fallback_to_primary=fallback,
            displays=copy.deepcopy(screens),
        ))
    return docs


class ProductValidateTest(unittest.TestCase):
    def test_simulated_topology_is_not_physical(self):
        result = validate(records(False), SHA)
        self.assertEqual(result['counts'], [2, 1, 2])
        self.assertEqual(result['retired_id'], 1)
        self.assertEqual(result['physical'], 'NOT_RUN')

    def test_operator_flag_is_labeled_attested(self):
        result = validate(records(True), SHA)
        self.assertEqual(result['physical'], 'ATTESTED')

    def test_only_secondary_falls_back_to_primary(self):
        docs = records(False)
        docs[0]['selected'] = [1]
        docs[1]['selected'] = [0]
        docs[1]['fallback_to_primary'] = True
        docs[2]['selected'] = [0]
        self.assertEqual(validate(docs, SHA)['physical'], 'NOT_RUN')

    def test_refusals(self):
        def reuse(docs):
            docs[2]['displays'][1]['id'] = 1

        def misselect(docs):
            docs[1]['selected'] = [0]
            docs[1]['fallback_to_primary'] = True

        def move_primary(docs):
            docs[1]['displays'][0]['w'] = 1280

        def auto_select(docs):
            docs[2]['selected'] = [0, 2]

        def mixed_flag(docs):
            docs[2]['physical_hotplug'] = True

        def same_generation(docs):
            docs[2]['generation'] = docs[1]['generation']

        for mutate in (reuse, misselect, move_primary, auto_select, mixed_flag, same_generation):
            with self.subTest(case=mutate):
                docs = records(False)
                mutate(docs)
                with self.assertRaises(ValueError):
                    validate(docs, SHA)

    def test_cli_does_not_treat_synthetic_as_physical(self):
        script = Path(__file__).with_name('product_validate.py')
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name, doc in zip(('before.json', 'removed.json', 'restored.json'), records(False)):
                path = Path(tmp) / name
                path.write_text(json.dumps(doc), encoding='utf-8')
                paths.append(str(path))
            plain = subprocess.run(
                [sys.executable, str(script), '--candidate', SHA, *paths],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(plain.returncode, 0, plain.stderr)
            self.assertIn('Physical hotplug: NOT_RUN', plain.stdout)
            self.assertNotIn('ATTESTED', plain.stdout)
            required = subprocess.run(
                [sys.executable, str(script), '--require-physical', '--candidate', SHA, *paths],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(required.returncode, 2)
            self.assertIn('NOT_RUN', required.stderr)


if __name__ == '__main__':
    unittest.main()
