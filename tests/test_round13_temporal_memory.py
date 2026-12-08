import unittest
import torch
from physical_evidence_gnn_round13 import TemporalEvidenceMemory, encode, DETERMINACY


class TemporalMemoryTests(unittest.TestCase):
    def setUp(self):
        torch.manual_seed(14)
        self.model = TemporalEvidenceMemory(3, 8).eval()
        self.x = torch.zeros(4, 3)
        self.ei = torch.tensor([[0, 1, 2, 0], [1, 2, 3, 3]])
        self.rel = torch.tensor([0, 6, 0, 0])
        self.states = torch.tensor([0, 4, 2, 0])
        self.grades = torch.tensor([0, 11, 0, 0])
        self.times = torch.tensor([1701468974000000000 + i*1000000000 for i in range(4)])

    def run_model(self, indices=None, states=None, times=None, edges=None):
        if indices is None:
            indices = torch.arange(4)
        return self.model(self.x, (self.ei if edges is None else edges)[:, indices],
                          self.rel[indices], (self.states if states is None else states)[indices],
                          self.grades[indices], (self.times if times is None else times)[indices])

    def test_unknown_state_is_rejected(self):
        with self.assertRaises(ValueError):
            encode(['UNKNOWN_STATE'], DETERMINACY)

    def test_future_events_cannot_change_prefix_scores(self):
        full = self.run_model()['event_logits']
        prefix = self.run_model(torch.arange(2))['event_logits']
        torch.testing.assert_close(full[:2], prefix)

    def test_disallowed_event_does_not_modify_memory_or_clock(self):
        for state in (3, 5, 6):
            states = self.states.clone(); states[1] = state
            full = self.run_model(states=states)
            reduced = self.run_model(torch.tensor([0, 2, 3]), states=states)
            torch.testing.assert_close(full['memory'], reduced['memory'])
            torch.testing.assert_close(full['event_logits'][[0, 2, 3]], reduced['event_logits'])

    def test_tied_events_share_pre_update_memory(self):
        times = self.times.clone(); times[1] = times[0]
        permutation = torch.tensor([1, 0, 2, 3])
        first = self.run_model(times=times)
        second = self.run_model(permutation, times=times)
        torch.testing.assert_close(first['memory'], second['memory'])
        torch.testing.assert_close(first['event_logits'], second['event_logits'][torch.argsort(permutation)])

    def test_constant_clock_shift_does_not_change_scores(self):
        a = self.run_model()['event_logits']
        b = self.run_model(times=self.times + 700000000000000)['event_logits']
        torch.testing.assert_close(a, b)

    def test_backward_is_finite_and_causality_is_not_valid(self):
        result = self.run_model()
        result['event_logits'].square().sum().backward()
        gradients = [p.grad for p in self.model.parameters() if p.grad is not None]
        self.assertTrue(gradients)
        self.assertTrue(all(torch.isfinite(g).all() for g in gradients))
        self.assertFalse(result['causal_valid'].any())
        self.assertFalse(result['causal_logits'].any())


if __name__ == '__main__':
    unittest.main()
