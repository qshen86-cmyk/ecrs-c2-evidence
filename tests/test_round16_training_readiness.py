import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import torch

from round16_gnn_training import ARMS, TrainingData, ThreatModel, file_hash, score_metrics, verify_data_inventory, verify_readiness
from round16_prepare_training import component_splits, flow_labels, group_hash_splits, make_histories
from round16_verify_training import independent_labels, verify_histories


class Round16TrainingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/'data'
        folder = self.root/'short'; folder.mkdir(parents=True)
        src = np.array([11,11,11,11,77], np.int32)
        dst = np.array([22,33,44,22,22], np.int32)
        times = np.array([0,1,1,2,3], np.int64)*1_000_000_000
        split = np.zeros(5, np.int8)
        history, _ = make_histories(src,dst,times,split)
        arrays = dict(features=np.arange(70,dtype=np.float32).reshape(5,14)/70,
            src=src,dst=dst,timestamp_ns=times,flow_id=np.arange(1,6,dtype=np.int32),
            source_label=np.array([0,1,-1,0,1],np.int8),split=split,component=np.arange(5,dtype=np.int32),history=history)
        for name, values in arrays.items():np.save(folder/(name+'.npy'),values)
        (self.root/'normalization.json').write_text(json.dumps(dict(mean=[0.]*14,std=[1.]*14)))
        (self.root/'training_data_audit.json').write_text(json.dumps(dict(class_coverage_gate=True)))
        self.data = TrainingData(self.root)
        # Close synthetic .npy mappings before tamper tests and Windows temp
        # directory cleanup; production inputs remain read-only memmaps.
        mapped=self.data.arr
        self.data.arr={name:np.array(values) for name,values in mapped.items()}
        for values in mapped.values():values._mmap.close()

    def test_source_contains_target_and_unknown_not_benign(self):
        counts = np.array([[0,5,0,0],[1,5,0,0],[0,0,0,0],[8,5,1,0],[0,5,1,1],[0,0,1,0]])
        expected = np.array([0,-1,-1,1,-1,1],np.int8)
        np.testing.assert_array_equal(flow_labels(counts),expected)
        np.testing.assert_array_equal(independent_labels(counts),expected)

    def test_histories_exclude_equal_time_future_and_other_partition(self):
        a = self.data.arr
        self.assertEqual(a['history'][2][a['history'][2]>=0].tolist(),[0,2])
        self.assertEqual(a['history'][3][a['history'][3]>=0].tolist(),[0,1,2,3])
        self.assertTrue(verify_histories(a)['strict_past'])
        split=np.array([0,1,0,0,-1],np.int8)
        history,_=make_histories(a['src'],a['dst'],a['timestamp_ns'],split)
        self.assertEqual(history[3][history[3]>=0].tolist(),[0,2,3])
        self.assertTrue(np.all(history[4]==-1))

    def test_history_horizon_and_truncation(self):
        src=np.ones(40,np.int32);dst=src*2;times=np.arange(40,dtype=np.int64)*1_000_000_000
        history,truncated=make_histories(src,dst,times,np.zeros(40,np.int8))
        self.assertEqual(history[-1].tolist(),list(range(7,40)))
        self.assertEqual(truncated,7)
        times[-1]=1_900_000_000_000
        history,_=make_histories(src,dst,times,np.zeros(40,np.int8))
        self.assertEqual(history[-1][history[-1]>=0].tolist(),[39])

    def test_independent_history_verifier_rejects_future_or_cross_partition(self):
        a=dict(self.data.arr);a['history']=np.array(a['history']);a['history'][1,-2]=4
        with self.assertRaisesRegex(ValueError,'history mismatch'):verify_histories(a)
        a=dict(self.data.arr);a['split']=np.array([1,0,0,0,0],np.int8)
        with self.assertRaisesRegex(ValueError,'history mismatch'):verify_histories(a)

    def test_hash_split_preserves_groups_without_label_input(self):
        groups=np.array([0,1,0,2,1,2,3],np.int32)
        split,description=group_hash_splits(groups)
        self.assertFalse(description['temporal_generalization_claim'])
        self.assertEqual(split[0],split[2]);self.assertEqual(split[1],split[4]);self.assertEqual(split[3],split[5])
        np.testing.assert_array_equal(split,group_hash_splits(groups)[0])

    def test_chronological_component_span_is_purged(self):
        hour=3_600_000_000_000
        groups=np.array([0,0,1,2],np.int32)
        start=np.array([1,25,26,49],np.int64)*hour
        available=start+hour//10
        split,_=component_splits(groups,start,available,0)
        self.assertEqual(split.tolist(),[-1,-1,1,2])

    def test_labels_and_global_ids_cannot_change_inputs(self):
        before=self.data.batch([3])
        self.data.arr['source_label']=np.ones(5,np.int8)
        self.data.arr['flow_id']=np.arange(100,105)
        self.data.arr['component']=np.full(5,999)
        after=self.data.batch([3])
        for key in before:self.assertTrue(torch.equal(before[key],after[key]),key)

    def test_future_mutation_cannot_change_query_batch(self):
        before=self.data.batch([3])
        for key in ('features','src','dst','timestamp_ns'):
            values=np.array(self.data.arr[key]);values[4]=777;self.data.arr[key]=values
        after=self.data.batch([3])
        for key in before:self.assertTrue(torch.equal(before[key],after[key]),key)

    def test_unknown_not_a_training_target(self):
        self.assertEqual(self.data.queries(0).tolist(),[0,1,3,4])

    def test_arms_share_observations_topology_and_relative_time(self):
        baseline=self.data.batch([3])
        for arm in ('current_mlp','flat_history_mlp','history_gru','temporal_gnn','endpoint_degree'):
            batch=self.data.batch([3],arm)
            for key in baseline:self.assertTrue(torch.equal(batch[key],baseline[key]),(arm,key))
        repeated=self.data.batch([3],'history_repeat')
        self.assertTrue(torch.equal(repeated['mask'],baseline['mask']))
        self.assertTrue(torch.equal(repeated['token'][:,:,14:],baseline['token'][:,:,14:]))

    def test_all_arms_forward_and_gnn_is_invariant_to_endpoint_renaming(self):
        batch=self.data.batch([3])
        for arm in ARMS:
            torch.manual_seed(16);model=ThreatModel(arm).eval()
            with torch.no_grad():out=model(batch)
            self.assertEqual(tuple(out.shape),(1,));self.assertTrue(torch.isfinite(out).all())
        torch.manual_seed(16);model=ThreatModel('temporal_gnn').eval()
        renamed=dict(batch);renamed['src']=(batch['src']+17)%66;renamed['dst']=(batch['dst']+17)%66
        with torch.no_grad():
            self.assertTrue(torch.equal(model(batch),model(renamed)))

    def test_raw_ip_code_renaming_leaves_batch_local_incidence_unchanged(self):
        before=self.data.batch([3])
        for name in ('src','dst'):
            # Non-order-preserving one-to-one recoding of raw observation IDs.
            self.data.arr[name]=np.array([10000-int(x)*7 for x in self.data.arr[name]])
        after=self.data.batch([3])
        for key in before:self.assertTrue(torch.equal(before[key],after[key]))

    def test_metrics_ties_and_class_failure(self):
        result=score_metrics([0,0,1,1],[.1,.4,.35,.8])
        self.assertAlmostEqual(result['auroc'],.75)
        self.assertAlmostEqual(result['average_precision'],5/6)
        tied=score_metrics([0,1],[.5,.5])
        self.assertEqual(tied['auroc'],.5);self.assertEqual(tied['average_precision'],.5)
        self.assertIsNone(score_metrics([0,0],[.1,.9])['auroc'])
        with self.assertRaises(ValueError):score_metrics([0,-1],[.1,.9])
        with self.assertRaises(ValueError):score_metrics([0,1],[.1,float('nan')])

    def test_inventory_rejects_changed_data_and_wrong_root(self):
        verified=self.root.parent/'verified.json'
        feature=self.root/'short/features.npy'
        entry=dict(bytes=feature.stat().st_size,sha256=file_hash(feature))
        verified.write_text(json.dumps(dict(status='PASS',data_root=str(self.root),files={'short/features.npy':entry})))
        self.assertEqual(verify_data_inventory(self.root,verified)['status'],'PASS')
        with self.assertRaises(ValueError):verify_data_inventory(self.root.parent,verified)
        feature.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'changed'):verify_data_inventory(self.root,verified)

    def test_status_string_alone_cannot_authorize_training(self):
        (self.root/'readiness.json').write_text(json.dumps(dict(status='NOT_READY')))
        with self.assertRaisesRegex(ValueError,'readiness'):verify_readiness(self.root)
        marker=self.root/'bound.txt';marker.write_text('changed')
        (self.root/'readiness.json').write_text(json.dumps(dict(status='READY_FOR_CONDITIONAL_GNN_TRAINING',
            required_bindings=[dict(path=str(marker),sha256='0'*64)])))
        with self.assertRaisesRegex(ValueError,'input changed'):verify_readiness(self.root)


if __name__=='__main__':unittest.main()
