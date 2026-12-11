# RITA v5 reproduction harness

`zz_rita_repro_test.go` is a temporary test file that calls the unexported
RITA v5 beacon scoring functions from inside the official `analysis` package.
It is not part of the RITA distribution.

## Reproduce

1. Clone the official RITA v5 source:

   ```bash
   git clone --depth 1 https://github.com/activecm/rita.git
   ```

2. Copy the harness into the `analysis` package:

   ```bash
   cp rita_repro/zz_rita_repro_test.go rita/analysis/
   ```

3. Build the host-pair inputs with the scripts in `annotation/`:

   ```bash
   python -I annotation/round570_build_rita_input.py
   python -I annotation/round570_build_rita_iot23.py --captures 36-1 49-1 48-1
   ```

4. Run the official functions in a Go container. RITA's `go.mod` requires
   Go 1.22.3; the command below uses `golang:1.22`:

   ```bash
   docker run --rm \
     -v "$PWD/rita:/src" \
     -v "$PWD/results/round570_rita_repro:/data" \
     -w /src \
     -e RITA_REPRO_INPUT=/data/ctu13_host_pairs.json \
     -e RITA_REPRO_OUTPUT=/data/ctu13_rita_scores.json \
     golang:1.22 go test ./analysis -run TestRitaRepro -v -timeout 30m
   ```

5. Re-run the comparison:

   ```bash
   python -I annotation/round570_rita_compare.py
   python -I annotation/round570_rita_iot23_eval.py
   ```

The harness uses RITA's official defaults: 0.25/0.25/0.25/0.25 weights,
`UniqueConnectionThreshold=4`, duration 6/12 h, histogram 24 h with mode
sensitivity 0.05, bimodal outlier removal 1, and bimodal minimum 11 h.
It is a scoring-function reproduction, not the full ClickHouse ingestion/UI
stack. The full-text comparison and caveats are in
`docs/ROUND570_RITA_REPRO.md`.
