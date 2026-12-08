"""Round 540: partial-identification LP sanity tests."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'pid540', ROOT / 'annotation' / 'round540_partial_id.py')
pid = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pid)


def test_bounds_are_ordered():
    p = {(1, 1): 0.6, (1, 0): 0.1, (0, 1): 0.1, (0, 0): 0.2}
    b = pid.cell_bounds(p, 0.2, 0.1, 0.2, 0.3, 1, 1)
    assert b is not None
    assert 0.0 <= b['lower'] <= b['upper'] <= 1.0


def test_empty_cell_returns_none():
    p = {(1, 1): 1.0, (1, 0): 0.0, (0, 1): 0.0, (0, 0): 0.0}
    assert pid.cell_bounds(p, 0.2, 0.1, 0.2, 0.3, 0, 0) is None
