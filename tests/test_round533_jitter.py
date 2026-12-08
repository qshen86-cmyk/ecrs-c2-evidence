"""Round 533: deterministic clock-skew view tests."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'jit533', ROOT / 'annotation' / 'make_jitter_steps.py')
jit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jit)


def test_zero_amplitude_is_zero():
    assert jit.step_offset('s01', 0.0) == 0.0


def test_offset_is_deterministic_and_bounded():
    a = jit.step_offset('s02', 0.1)
    b = jit.step_offset('s02', 0.1)
    assert a == b
    assert abs(a) <= 0.1


def test_steps_differ():
    vals = {jit.step_offset(f's{i:02d}', 0.1) for i in range(10)}
    assert len(vals) > 1
