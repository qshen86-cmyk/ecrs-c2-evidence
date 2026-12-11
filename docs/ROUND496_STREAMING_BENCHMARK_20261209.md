# Round 496 benchmark correction

Date: 2026-12-09.

## What changed

The earlier benchmark reported three rates that used different denominators:

- `flows_per_s = flows / (parse + aggregate)`, excluding scoring;
- `windows_per_s = windows / (aggregate + score)`, excluding parsing;
- `entities_per_s = entities / score`, excluding parsing and aggregation,
  and measured with `tracemalloc` active, which slowed the scoring loop.

The three numbers were quoted together as if they came from one run. They did
not, and the entity rate was tracing-inflated. The revised script reports one
end-to-end denominator plus a clearly labelled stage breakdown.

## Current measurement

Capture: `2024-02-25__part-00000-...-c000.snappy.parquet` (UWF 2024).
Flows 255,443; 5-min windows 1,088; entity scores 15,007.
Five runs; warm-cache medians.

| Stage | Median | Rate |
|---|---:|---:|
| parse | 0.526 s | 485,633 flows/s |
| aggregate | 1.890 s | — |
| score | 0.216 s | 69,477 entity scores/s |
| end-to-end | 2.634 s | 96,979 flows/s; 413.06 windows/s; 5,697.4 entity scores/s |

Latency per window: p50 0.173 ms, p95 0.440 ms, p99 0.573 ms.
Process RSS peak: 314.4 MB. Cold run: 2.788 s total.

Hardware: Intel64 Family 6 Model 183 Stepping 1, 28 logical CPUs, 68.5 GB
RAM, Windows 10 (10.0.26300), Python 3.11.7, NumPy 1.26.4. Single-threaded.

## Mapping to the old numbers

| Old quote | Old meaning | Current comparable value |
|---|---|---|
| 122k flows/s | flows / (parse + aggregate) | 105,730 flows/s (same stage) |
| 286 windows/s | windows / (aggregate + score) | 516.62 windows/s (same stage) |
| 6,849 entities/s | entities / score, with tracing | 69,477 entities/s (same stage, no tracing) |

The end-to-end values are **96,979 flows/s, 413 windows/s, and 5,697 entity
scores/s**. The manuscript now quotes these and says explicitly which stage
each number covers.

## Reproduction

- `annotation/streaming_benchmark.py`
- `results/round496_streaming_benchmark.json`
- `results/round496_streaming_benchmark.md`
