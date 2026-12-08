import unittest
import numpy as np
import torch

from endpoint_graph_round12_data import BottomGraph, graph_arrays
from endpoint_graph_round12_model import tensor_data
from round14_detection_benchmark import ProjectedEvidenceModel, ARMS
from round14_additional_baselines import AdditionalBaseline, ARMS as EXTRA_ARMS
from round13_evidence_qualification import qualify_reference


class DetectionProjectionTests(unittest.TestCase):
    def inputs(self):
        graphs=[]
        for i in range(4):
            g=BottomGraph()
            for j in range(4):
                g.add((f'a{j%2}',f'b{j%3}',j%2,1,j),[0,0,1],[None,None,{'row':j}])
            ar,_=graph_arrays(g.cells);graphs.append(ar)
        arrays={k:np.stack([a[k] for a in graphs]) for k in graphs[0]}
        metadata=[dict(campaign='toy',window_index=i) for i in range(4)]
        return tensor_data(arrays,metadata,'temporal_gnn',device='cpu')

    def test_projection_backprop_and_future_isolation(self):
        for arm in ARMS + EXTRA_ARMS:
            with self.subTest(arm=arm):
                torch.manual_seed(14)
                model=(AdditionalBaseline(arm) if arm in EXTRA_ARMS else ProjectedEvidenceModel(arm)).eval()
                d=self.inputs()
                initial=model(d)
                initial.square().mean().backward()
                self.assertTrue(all(torch.isfinite(p.grad).all() for p in model.parameters() if p.grad is not None))
                other={k:v.clone() for k,v in d.items()}
                other['node_attr'][3]=.873
                other['edge_attr'][3]=.226
                with torch.no_grad(): changed=model(other)
                torch.testing.assert_close(initial[:3],changed[:3],atol=1e-6,rtol=1e-6)

    def test_nanosecond_storage_is_not_measured_precision(self):
        q=qualify_reference({'path':'data/derived/phase2_merged_exploratory_v2/packet_membership.csv.gz','time_precision_ns':1})
        self.assertNotIn('time_precision_ns',q)
        self.assertEqual(q['storage_unit_ns'],1)
        self.assertEqual(q['capture_tick_ns'],1000)
        self.assertIsNone(q['clock_accuracy_ns'])


if __name__=='__main__':unittest.main()
