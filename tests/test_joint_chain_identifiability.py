import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from joint_chain_identifiability import JointChainModel,exhaustive_query


def diamond(correlated=True):
    return {'nodes':['s','a','b','t'],'variables':['x'],'clauses':[],
        'edges':[{'id':'sa','source':'s','target':'a','guard':['x']},
            {'id':'at','source':'a','target':'t','guard':['x'] if correlated else ['!x']},
            {'id':'sb','source':'s','target':'b','guard':['!x']},
            {'id':'bt','source':'b','target':'t','guard':['!x'] if correlated else ['x']}]}


class JointChainTests(unittest.TestCase):
    def test_certain_reachability_does_not_require_one_certain_fixed_path(self):
        r=JointChainModel(diamond()).query('s','t')
        self.assertEqual(r['state'],'ENTAILED');self.assertFalse(r['certain_fixed_path'])

    def test_edgewise_union_can_fabricate_an_infeasible_path(self):
        r=JointChainModel(diamond(False)).query('s','t')
        self.assertEqual(r['state'],'REFUTED');self.assertTrue(r['path_in_edgewise_union'])

    def test_identical_edge_states_can_hide_opposite_chain_answers(self):
        a=JointChainModel(diamond()).query('s','t');b=JointChainModel(diamond(False)).query('s','t')
        self.assertEqual(a['edge_states'],b['edge_states']);self.assertNotEqual(a['state'],b['state'])

    def test_unsatisfiable_worlds_never_certify_vacuous_chains(self):
        s=diamond();s['clauses']=[['x'],['!x']]
        self.assertEqual(JointChainModel(s).query('s','t')['state'],'INCONSISTENT')

    def test_correlated_models_match_independent_exhaustive_reachability(self):
        endpoints=[('s','a'),('a','t'),('s','t')]
        for guards in itertools.product(('x','!x','y','!y'),repeat=3):
            for clauses in ([],[['x','y']],[['!x','y'],['x','!y']]):
                spec={'nodes':['s','a','t'],'variables':['x','y'],'clauses':clauses,
                    'edges':[{'id':str(i),'source':u,'target':v,'guard':[g]} for i,((u,v),g) in enumerate(zip(endpoints,guards))]}
                expected=exhaustive_query(spec,'s','t')['state']
                self.assertEqual(JointChainModel(spec).query('s','t')['state'],expected)

    def test_cycles_and_zero_length_paths(self):
        s=diamond();s['edges'].append({'id':'as','source':'a','target':'s','guard':[]})
        for a,b in (('s','s'),('t','s'),('a','b')):
            self.assertEqual(JointChainModel(s).query(a,b)['state'],exhaustive_query(s,a,b)['state'])


if __name__=='__main__':unittest.main()
