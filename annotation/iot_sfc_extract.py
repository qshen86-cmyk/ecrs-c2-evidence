"""Extract a compact flow table from the 13.5 GB IoT-SFC CSV.

Keeps all attack-window conn rows and a deterministic 1/20 sample of
background conn rows, with the fields needed for entity-window scoring:
timestamp, endpoints, ports, bytes, attack type, window id.
"""
from __future__ import annotations

import sys
from pathlib import Path
from zipfile import ZipFile

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

ARCHIVE = Path('data/external_public/iot_sfc_v8_round288/iot_dataset_v7.zip')
OUT = Path('data/external_public/iot_sfc_v8_round288/iot_sfc_flows_compact.parquet')
COLS = ['ts', 'uid', 'orig_h', 'resp_h', 'orig_p', 'resp_p', 'proto',
        'orig_bytes', 'resp_bytes', 'duration', 'conn_state', 'label_source',
        'type_of_attack', 'window_id', 'log_type']
CHUNK = 500_000
SCHEMA = pa.schema([
    ('ts', pa.float64()), ('src', pa.string()), ('dst', pa.string()),
    ('sport', pa.int32()), ('dport', pa.int32()), ('proto', pa.string()),
    ('ob', pa.float64()), ('rb', pa.float64()),
    ('dur', pa.float64()), ('state', pa.string()),
    ('source', pa.string()), ('atype', pa.string()),
    ('window_id', pa.int32()),
])


def main():
    writer = pq.ParquetWriter(OUT, SCHEMA, compression='zstd')
    total_in = total_out = 0
    with ZipFile(ARCHIVE) as z:
        member = z.namelist()[0]
        with z.open(member) as fh:
            reader = pd.read_csv(fh, usecols=COLS, dtype=str,
                                 chunksize=CHUNK, low_memory=False)
            for i, chunk in enumerate(reader, 1):
                total_in += len(chunk)
                c = chunk[(chunk['log_type'] == 'conn')
                          & chunk['label_source'].isin(['window', 'background'])]
                if c.empty:
                    continue
                bg = c['label_source'] == 'background'
                if bg.any():
                    h = pd.util.hash_pandas_object(c.loc[bg, 'uid'],
                                                   index=False)
                    keep_bg = (h % 20 == 0).to_numpy()
                    idx_bg = c.index[bg][keep_bg]
                    c = pd.concat([c.loc[~bg], c.loc[idx_bg]])
                out = pd.DataFrame({
                    'ts': pd.to_numeric(c['ts'], errors='coerce'),
                    'src': c['orig_h'], 'dst': c['resp_h'],
                    'sport': pd.to_numeric(c['orig_p'], errors='coerce'),
                    'dport': pd.to_numeric(c['resp_p'], errors='coerce'),
                    'proto': c['proto'], 'ob': pd.to_numeric(
                        c['orig_bytes'], errors='coerce'),
                    'rb': pd.to_numeric(c['resp_bytes'], errors='coerce'),
                    'dur': pd.to_numeric(c['duration'], errors='coerce'),
                    'state': c['conn_state'], 'source': c['label_source'],
                    'atype': c['type_of_attack'],
                    'window_id': pd.to_numeric(c['window_id'],
                                               errors='coerce'),
                }).dropna(subset=['ts', 'src', 'dst'])
                out['sport'] = out['sport'].fillna(0).astype('int32')
                out['dport'] = out['dport'].fillna(0).astype('int32')
                out['window_id'] = out['window_id'].fillna(-1).astype('int32')
                table = pa.Table.from_pandas(out, schema=SCHEMA,
                                             preserve_index=False)
                writer.write_table(table)
                total_out += len(out)
                if i % 10 == 0:
                    print(f'chunk {i} in={total_in} out={total_out}',
                          flush=True)
    writer.close()
    print('done in', total_in, 'out', total_out, '->', OUT)


if __name__ == '__main__':
    main()
