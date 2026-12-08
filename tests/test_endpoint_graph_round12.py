import unittest
import numpy as np
from endpoint_graph_round12_data import BottomGraph,graph_arrays,service,string_classify
import pyarrow as pa
import torch
from endpoint_graph_round12_model import EndpointModel,tensor_data,relabel_tensor,histories,rewired_targets
from endpoint_graph_round12_train import split_roles,training_weights


class EndpointGraphDataTests(unittest.TestCase):
    def test_selection_is_duplicate_and_order_stable(self):
        keys=[(f'a{i}',f'b{i}',i%2,i%7,i%5) for i in range(100)]
        a=BottomGraph(8);b=BottomGraph(8)
        for key in keys:a.add(key,[1,0,0],[{'row':0},None,None])
        for key in reversed(keys):
            for _ in range(3):b.add(key,[1,0,0],[{'row':0},None,None])
        self.assertEqual(set(a.cells),set(b.cells))

    def test_labels_do_not_change_selection_or_features(self):
        a=BottomGraph();b=BottomGraph()
        for i in range(80):
            key=(f'a{i}',f'b{i}',i%2,i%7,i%5)
            a.add(key,[1,0,0],[{'row':i},None,None])
            b.add(key,[0,1,0],[None,{'row':i},None])
        x,_=graph_arrays(a.cells);z,_=graph_arrays(b.cells)
        for k in ['src','dst','edge_attr','edge_mask','node_attr','node_mask']:np.testing.assert_array_equal(x[k],z[k])

    def test_unknown_background_not_a_clean_negative(self):
        graph=BottomGraph()
        graph.add(('a','b',0,1,0),[10,0,1],[{'row':0},None,{'row':1}])
        x,_=graph_arrays(graph.cells)
        self.assertEqual(int(x['y'][0]),-1);self.assertEqual(int(x['legacy_y'][0]),0)

    def test_positive_cell_can_contain_unknown_context(self):
        graph=BottomGraph();graph.add(('a','b',0,1,0),[0,2,3],[None,{'row':0},{'row':2}])
        x,_=graph_arrays(graph.cells);self.assertEqual(int(x['y'][0]),1)

    def test_ports_not_truncated_to_signed16(self):
        x=string_classify(pa.array(['65535','3389']),int)
        self.assertEqual(int(x[0]),65535);self.assertEqual(service(65535,3389),2)

    def test_features_bounded_and_empty_graph_explicit(self):
        x,_=graph_arrays({})
        self.assertEqual(float(x['node_mask'].sum()),0)
        self.assertTrue(np.all(x['y']==-1))

    def toy(self,n=20):
        graph=BottomGraph()
        for i in range(12):
            graph.add((f'a{i%3}',f'b{i%4}',0,1,i%5),[1,0,0],[{'row':i},None,None])
        a,_=graph_arrays(graph.cells)
        arrays={k:np.stack([v]*n) for k,v in a.items()}
        metadata=[dict(campaign='test',window_index=i,domain='unsw_nb15') for i in range(n)]
        return arrays,metadata

    def test_message_model_is_node_relabel_invariant(self):
        arrays,metadata=self.toy(4)
        d=tensor_data(arrays,metadata,'temporal_gnn',device='cpu')
        torch.manual_seed(12);model=EndpointModel('temporal_gnn').eval()
        with torch.no_grad():
            a=model(d);b=model(relabel_tensor(d,torch.randperm(128)))
        np.testing.assert_allclose(a.numpy(),b.numpy(),atol=2e-7,rtol=0)

    def test_rewiring_retains_destination_degree_and_attributes(self):
        arrays,metadata=self.toy(4)
        dst,_=rewired_targets(arrays,metadata)
        for i in range(4):
            n=int(arrays['edge_mask'][i].sum())
            np.testing.assert_array_equal(np.sort(dst[i,:n]),np.sort(arrays['dst'][i,:n]))

    def test_blocked_fit_never_reads_test_or_calibration_histories(self):
        _,metadata=self.toy(120)
        hist=histories(metadata)
        for fold in range(3):
            roles=split_roles(metadata,'within','unsw_nb15',fold)
            for i in np.flatnonzero(roles=='train'):
                context=hist[i][hist[i]<len(metadata)]
                self.assertFalse(np.any(np.isin(roles[context],['test','calibration'])))

    def test_unknown_and_nontrain_labels_have_zero_weight(self):
        y=np.array([[0,1,-1],[0,1,1],[0,1,-1]])
        w=training_weights(y,['a','a','a'],np.array(['train','test','calibration']))
        self.assertAlmostEqual(float(w.sum()),1)
        self.assertEqual(float(w[0,2]),0)
        self.assertEqual(float(w[1:].sum()),0)

    def test_independent_rank_metrics_handle_score_ties(self):
        from verify_endpoint_graph_round12 import independent_metrics
        result=independent_metrics(np.array([1,0,1,0,-1]),np.array([.8,.8,.3,.1,.99]),np.array([1,1,0,0,1],bool))
        self.assertEqual(result['rows'],4)
        self.assertAlmostEqual(result['auroc'],.625)
        self.assertAlmostEqual(result['ap'],7/12)

    def test_other_graphs_do_not_enter_purged_training_outputs(self):
        arrays,metadata=self.toy(40);roles=split_roles(metadata,'within','unsw_nb15',1)
        d=tensor_data(arrays,metadata,'temporal_gnn',device='cpu')
        other={k:v.clone() for k,v in d.items()}
        held=torch.tensor(np.flatnonzero(roles=='test'))
        other['node_attr'][held]=.987
        other['edge_attr'][held]=.123
        torch.manual_seed(12);model=EndpointModel('temporal_gnn').eval()
        with torch.no_grad():x=model(d);z=model(other)
        train=np.flatnonzero(roles=='train')
        self.assertGreater(len(train),0)
        np.testing.assert_array_equal(x[train].numpy(),z[train].numpy())


if __name__=='__main__':unittest.main()
