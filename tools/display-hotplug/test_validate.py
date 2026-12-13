import copy
import unittest
from validate import validate
SHA='a'*40
A=dict(x=0,y=0,w=1920,h=1080,primary=True)
B=dict(x=-1920,y=0,w=1920,h=1080,primary=False)
def records():
    return [dict(schema=1,kind='operator-os-observation',candidate=SHA,phase=p,
                 utc=f'2026-12-13T00:00:0{i}+00:00',coordinate_units='WinForms process bounds',
                 screens=copy.deepcopy(r)) for i,(p,r) in enumerate(
                     [('before',[A,B]),('removed',[A]),('restored',[B,A])])]
class Test(unittest.TestCase):
    def test_reordered_return(self): self.assertEqual(validate(records(),SHA),[2,1,2])
    def test_refusals(self):
        for f in [lambda d:d[0].update(candidate='f'*40),lambda d:d[2].update(utc=d[0]['utc']),
                  lambda d:d[1].update(screens=[B]),lambda d:d[2].update(phase='before'),
                  lambda d:d[0].update(screens=[A,A]),lambda d:d[1].update(screens=[A,B]),
                  lambda d:d[2]['screens'][0].update(w=1280),
                  lambda d:d[0]['screens'][1].update(primary=True),
                  lambda d:d[2].update(utc='2026-12-13T00:00:03'),
                  lambda d:d[0].update(kind='mock'),lambda d:d[1]['screens'][0].update(x=True)]:
            with self.subTest(case=f):
                d=records();f(d)
                with self.assertRaises(ValueError):validate(d,SHA)
if __name__=='__main__': unittest.main()
