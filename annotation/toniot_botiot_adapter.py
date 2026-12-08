"""Schema adapter for TON-IoT and Bot-IoT CSVs (Round 507).

Both releases use different column names and different byte semantics. This
adapter normalizes a CSV row to the flow dict consumed by the C2 persistence
rule and the ECRS windowing code:

    {ts, src, sport, dst, dport, proto, ob, rb, label, detail}

It refuses to guess: missing timestamps, source/destination, or destination
port raise `EligibilityError` unless the caller supplies an explicit synthetic
clock (which marks the row as `ts_synthetic` and is ineligible for the C2
window protocol).

Pre-registration: docs/PREREGISTRATION_ROUND507_C2_EXTERNAL.md
"""
from __future__ import annotations

import datetime as dt
from typing import Dict, Iterable

TONIOT = {
    'src': ('src_ip', 'id.orig_h', 'SrcAddr'),
    'dst': ('dst_ip', 'id.resp_h', 'DstAddr'),
    'sport': ('src_port', 'id.orig_p', 'Sport'),
    'dport': ('dst_port', 'id.resp_p', 'Dport'),
    'proto': ('proto', 'Proto'),
    'ob': ('src_bytes', 'src_ip_bytes', 'orig_bytes', 'SrcBytes'),
    'rb': ('dst_bytes', 'dst_ip_bytes', 'resp_bytes'),
    'ts': ('ts', 'timestamp', 'Timestamp', 'StartTime', 'stime'),
    'label': ('type', 'label', 'Label'),
    'detail': ('attack_type', 'detail', 'type'),
}

BOTIOT = {
    'src': ('saddr', 'src_ip', 'SrcAddr'),
    'dst': ('daddr', 'dst_ip', 'DstAddr'),
    'sport': ('sport', 'src_port'),
    'dport': ('dport', 'dst_port'),
    'proto': ('proto',),
    'ob': ('src_bytes', 'bytes'),
    'rb': ('dst_bytes',),
    'ts': ('ts', 'timestamp', 'stime', 'StartTime'),
    'label': ('category', 'label', 'attack'),
    'detail': ('subcategory', 'category'),
}


class EligibilityError(ValueError):
    pass


def detect_schema(fieldnames: Iterable[str]) -> Dict[str, object]:
    names = {str(x).strip() for x in fieldnames}

    def has(aliases):
        return next((a for a in aliases if a in names), None)

    for name, spec in (('toniot', TONIOT), ('botiot', BOTIOT)):
        src, dst, dport = (has(spec['src']), has(spec['dst']),
                           has(spec['dport']))
        if src and dst and dport:
            return {'name': name, **{
                key: has(aliases) for key, aliases in spec.items()}}
    raise EligibilityError(
        f'unrecognized schema; fields={sorted(names)[:20]}')


def _num(value):
    if value in (None, ''):
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def parse_ts(value):
    if value in (None, ''):
        raise EligibilityError('missing timestamp')
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y/%m/%d %H:%M:%S.%f',
                '%Y-%m-%dT%H:%M:%S'):
        try:
            return dt.datetime.strptime(text, fmt).replace(
                tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
    try:
        return dt.datetime.fromisoformat(text).timestamp()
    except ValueError as exc:
        raise EligibilityError(f'unparseable timestamp: {text!r}') from exc


def to_flow(row, schema, synthetic_ts=None):
    def value(key):
        col = schema.get(key)
        return row.get(col) if col else None

    src, dst, dport = value('src'), value('dst'), value('dport')
    if not src or not dst or dport in (None, ''):
        raise EligibilityError('missing src/dst/dport')
    if value('ts') not in (None, ''):
        ts = parse_ts(value('ts'))
        synthetic = False
    elif synthetic_ts is not None:
        ts, synthetic = float(synthetic_ts), True
    else:
        raise EligibilityError('missing timestamp and no synthetic clock')

    ob = _num(value('ob'))
    rb = _num(value('rb'))
    flow = {
        'ts': ts, 'src': str(src), 'sport': int(_num(value('sport'))),
        'dst': str(dst), 'dport': int(_num(dport)),
        'proto': str(value('proto') or ''),
        'ob': ob, 'rb': rb,
        'label': str(value('label') or ''),
        'detail': str(value('detail') or ''),
    }
    if synthetic:
        flow['ts_synthetic'] = True
    return flow


def validate(flows):
    """Eligibility summary for a normalized flow list."""
    n = len(flows)
    labels = {}
    missing_ts = 0
    synthetic = 0
    for flow in flows:
        if 'ts_synthetic' in flow:
            synthetic += 1
        if flow.get('ts') is None:
            missing_ts += 1
        labels[flow.get('label', '')] = labels.get(
            flow.get('label', ''), 0) + 1
    eligible = (n > 0 and missing_ts == 0 and synthetic == 0
                and len(labels) >= 2)
    return {'n': n, 'labels': labels, 'missing_ts': missing_ts,
            'synthetic_ts': synthetic, 'eligible': eligible,
            'reason': (None if eligible else
                       'need real timestamps and at least two labels')}
