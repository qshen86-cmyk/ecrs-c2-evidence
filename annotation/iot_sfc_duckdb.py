"""Aggregate IoT-SFC with DuckDB, aligned to the dataset's attack windows.

Outputs:
  * iot_sfc_attacker_windows.parquet : one row per attack window_id for the
    attacker IP, with the features needed by scanner/flooder rules.
  * iot_sfc_background_entities.parquet : (5-min epoch window, entity)
    aggregates from background rows only, used as the benign reference.
  * iot_sfc_attack_types.parquet : window_id -> type_of_attack + start_ts.

Both attack and background rows use the same 5% hash sample, so counts are on
a common scale.
"""
from __future__ import annotations

from pathlib import Path

import duckdb

CSV = Path('data/external_public/iot_sfc_v8_round288/extracted/'
           'iot_dataset_v7.csv')
OUT = Path('data/external_public/iot_sfc_v8_round288')
ATTACKER = '192.168.0.2'
PRIVATE = r"'^(10\.|192\.168\.|127\.|172\.(1[6-9]|2[0-9]|3[01])\.)'"

SQL = f"""
CREATE TABLE conn AS
SELECT
  CAST(ts AS DOUBLE) AS ts,
  uid,
  orig_h AS src,
  resp_h AS dst,
  CAST(orig_p AS INTEGER) AS sport,
  CAST(resp_p AS INTEGER) AS dport,
  orig_bytes, resp_bytes,
  label_source, type_of_attack, window_id
FROM read_csv('{CSV.as_posix()}', header=true, all_varchar=true,
              ignore_errors=true)
WHERE log_type = 'conn'
  AND label_source IN ('window', 'background')
  AND hash(uid) % 20 = 0;

-- ---------------- attacker windows (exact dataset window_id) ----------------
CREATE TABLE atk_pairs AS
SELECT CAST(window_id AS INTEGER) AS wi, src AS ip, dst, dport,
       count(*) AS n, sum(CAST(orig_bytes AS DOUBLE)) AS ob
FROM conn
WHERE label_source = 'window' AND src = '{ATTACKER}'
  AND window_id IS NOT NULL AND window_id <> ''
GROUP BY 1, 2, 3, 4;

CREATE TABLE atk AS
SELECT wi, ip,
       sum(n) AS flows_out, sum(ob) AS bytes_out,
       count(DISTINCT dst) AS peers_out,
       count(DISTINCT dport) AS ports_out,
       max(n) AS repeat_max,
       sum(CASE WHEN regexp_matches(dst, {PRIVATE}) THEN 0 ELSE ob END)
         AS ext_bytes_out
FROM atk_pairs
GROUP BY 1, 2;

CREATE TABLE atk_start AS
SELECT CAST(window_id AS INTEGER) AS wi, min(ts) AS start_ts
FROM conn
WHERE label_source = 'window' AND window_id IS NOT NULL AND window_id <> ''
GROUP BY 1;

COPY (
  SELECT a.wi, s.start_ts, a.ip, a.flows_out, a.bytes_out, a.peers_out,
         a.ports_out, a.repeat_max, a.ext_bytes_out
  FROM atk a LEFT JOIN atk_start s USING (wi)
) TO '{(OUT / 'iot_sfc_attacker_windows.parquet').as_posix()}'
  (FORMAT PARQUET, COMPRESSION ZSTD);

-- ---------------- background benign reference ------------------------------
CREATE TABLE bg_pairs AS
SELECT CAST(floor(ts / 300) AS BIGINT) AS w, src AS ip, dst, dport,
       count(*) AS n, sum(CAST(orig_bytes AS DOUBLE)) AS ob
FROM conn
WHERE label_source = 'background'
GROUP BY 1, 2, 3, 4;

CREATE TABLE bg_out AS
SELECT w, ip, sum(n) AS flows_out, sum(ob) AS bytes_out,
       count(DISTINCT dst) AS peers_out, count(DISTINCT dport) AS ports_out,
       max(n) AS repeat_max,
       sum(CASE WHEN regexp_matches(dst, {PRIVATE}) THEN 0 ELSE ob END)
         AS ext_bytes_out
FROM bg_pairs GROUP BY 1, 2;

CREATE TABLE bg_in AS
SELECT CAST(floor(ts / 300) AS BIGINT) AS w, dst AS ip,
       count(*) AS flows_in, sum(CAST(resp_bytes AS DOUBLE)) AS bytes_in,
       count(DISTINCT src) AS peers_in, count(DISTINCT dport) AS in_ports
FROM conn
WHERE label_source = 'background'
GROUP BY 1, 2;

COPY (
  SELECT o.w, o.ip, o.flows_out, o.bytes_out, o.peers_out, o.ports_out,
         o.repeat_max, o.ext_bytes_out,
         coalesce(i.flows_in, 0) AS flows_in,
         coalesce(i.bytes_in, 0) AS bytes_in,
         coalesce(i.peers_in, 0) AS peers_in,
         coalesce(i.in_ports, 0) AS in_ports
  FROM bg_out o LEFT JOIN bg_in i USING (w, ip)
) TO '{(OUT / 'iot_sfc_background_entities.parquet').as_posix()}'
  (FORMAT PARQUET, COMPRESSION ZSTD);

-- ---------------- window metadata ------------------------------------------
COPY (
  SELECT CAST(window_id AS INTEGER) AS wi, min(ts) AS start_ts,
         string_agg(DISTINCT type_of_attack, ',') AS atype, count(*) AS n
  FROM conn
  WHERE label_source = 'window' AND type_of_attack IS NOT NULL
    AND type_of_attack <> '' AND window_id IS NOT NULL AND window_id <> ''
  GROUP BY 1
) TO '{(OUT / 'iot_sfc_attack_types.parquet').as_posix()}'
  (FORMAT PARQUET, COMPRESSION ZSTD);
"""


def main():
    con = duckdb.connect()
    con.execute("PRAGMA threads=8;")
    con.execute(SQL)
    for name in ('conn', 'atk', 'atk_start', 'bg_out'):
        print(name, con.execute(f'SELECT count(*) FROM {name}').fetchone()[0])
    print('wrote parquet tables to', OUT)


if __name__ == '__main__':
    main()
