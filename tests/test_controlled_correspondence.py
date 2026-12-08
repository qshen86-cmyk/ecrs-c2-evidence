import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))

from run_controlled_correspondence import all_pairs, command_context, metrics, normalize_graph
from verify_exact_step_commands import raw_command_equal
from inspect_captured_audit_logs import summarize_log


class ControlledCorrespondenceTests(unittest.TestCase):
    def test_ties_are_not_assigned_perfect_auc(self):
        score=metrics([1,1,1,1],[1,0,0,1],[0,0,1,1])
        self.assertEqual(score['auc'],0.5)
        self.assertEqual(score['mrr_tie_averaged'],0.75)
        self.assertEqual(score['hits_at_1_tie_averaged'],0.5)

    def test_candidate_pairs_are_exhaustive_and_have_one_match_per_query(self):
        pairs=all_pairs([0,1],[4,5])
        self.assertEqual(pairs,[(0,4,1,0),(0,5,0,0),(1,4,0,1),(1,5,1,1)])
        self.assertFalse({(a,b) for a,b,_,_ in pairs} & {(a,b) for a,b,_,_ in all_pairs([2],[6])})

    def test_no_hidden_edge_or_reverse_is_added_by_normalization(self):
        adj=normalize_graph(4,[(0,1),(1,2)])
        self.assertEqual(float(adj[2,3]),0)
        self.assertEqual(float(adj[3,2]),0)
        self.assertEqual(float(adj[1].sum()),1)

    def test_raw_command_equality_does_not_use_filename_substrings(self):
        self.assertTrue(raw_command_equal('sh -c groups','groups'))
        self.assertTrue(raw_command_equal('groups','groups'))
        self.assertFalse(raw_command_equal('sh -c cat /tmp/x','rm /tmp/x'))
        self.assertFalse(raw_command_equal('sh -c groups --help','groups'))

    def test_context_ignores_result_identity_and_keeps_competing_commands(self):
        groups={'a':{'node_id':'a','time_ns':20,'commands':[{'raw':'sh -c groups'}]},
                'b':{'node_id':'b','time_ns':5,'commands':[{'raw':'groups'}]}}
        tasks=[{'node_id':'task','dispatches':[{'command_raw':'groups','time_ns':10}],
                'results':[{'pid':'1','time_ns':30,'id':'target1'}]}]
        before=command_context(tasks,groups)
        tasks[0]['results']=[{'pid':'999','time_ns':0,'id':'different-target'}]
        self.assertEqual(before,command_context(tasks,groups))
        self.assertEqual([r['component'] for r in before],['a','b'])

    def test_captured_logs_require_time_overlap_before_pid_attribution(self):
        data=(b'type=SYSCALL msg=audit(100.0:1): pid=4127 ppid=1\n'
              b'type=SYSCALL msg=audit(200.5:2): pid=50 ppid=4127\n'
              b'type=PATH msg=audit(200.5:2): name="/tmp/x"\n')
        summary,witness=summarize_log(data,{'4127'},200_000_000_000,201_000_000_000)
        self.assertTrue(summary['phase2_time_overlap'])
        self.assertEqual(summary['selected_pid_syscalls_in_phase2_window'],{'50':1})
        self.assertEqual(len(witness),2)
        self.assertTrue(all(w['event_serial']=='2' for w in witness))
        historical,_=summarize_log(data,{'4127'},300_000_000_000,301_000_000_000)
        self.assertFalse(historical['phase2_time_overlap'])
        self.assertEqual(historical['selected_event_count_in_phase2_window'],0)


if __name__=='__main__':
    unittest.main()
