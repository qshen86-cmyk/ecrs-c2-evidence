package analysis

// Temporary reproduction harness: calls the official RITA v5 scoring
// functions on a JSON host-pair table. Not part of the RITA distribution.

import (
	"encoding/json"
	"os"
	"sort"
	"testing"
)

type reproPair struct {
	Key   string    `json:"key"`
	Pos   bool      `json:"pos"`
	Ts    []uint32  `json:"ts"`
	Bytes []float64 `json:"bytes"`
	Resp  []float64 `json:"resp"`
}

type reproInput struct {
	DatasetMin int64       `json:"dataset_min"`
	DatasetMax int64       `json:"dataset_max"`
	Pairs      []reproPair `json:"pairs"`
}

type reproOut struct {
	Key      string  `json:"key"`
	Pos      bool    `json:"pos"`
	N        int     `json:"n"`
	Unique   int     `json:"unique_ts"`
	TsScore  float64 `json:"ts_score"`
	DsScore  float64 `json:"ds_score"`
	DurScore float64 `json:"dur_score"`
	HistScore float64 `json:"hist_score"`
	Score    float64 `json:"rita_score"`
	Error    string  `json:"error,omitempty"`
}

func TestRitaRepro(t *testing.T) {
	inPath := os.Getenv("RITA_REPRO_INPUT")
	outPath := os.Getenv("RITA_REPRO_OUTPUT")
	if inPath == "" || outPath == "" {
		t.Skip("RITA_REPRO_INPUT/RITA_REPRO_OUTPUT not set")
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatal(err)
	}
	var in reproInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	out := make([]reproOut, 0, len(in.Pairs))
	for _, p := range in.Pairs {
		o := reproOut{Key: p.Key, Pos: p.Pos, N: len(p.Ts)}
		uniq := map[uint32]struct{}{}
		for _, v := range p.Ts {
			uniq[v] = struct{}{}
		}
		o.Unique = len(uniq)
		if o.Unique < 4 || len(p.Ts) >= 86400 {
			out = append(out, o)
			continue
		}
		sort.Slice(p.Ts, func(i, j int) bool { return p.Ts[i] < p.Ts[j] })
		tsScore, _, _, _, _, _, _, err := getTimestampScore(p.Ts)
		if err != nil {
			o.Error = err.Error()
			out = append(out, o)
			continue
		}
		dsScore, _, _, _, _, _, _, err := getDataSizeScore(p.Bytes)
		if err != nil {
			o.Error = err.Error()
			out = append(out, o)
			continue
		}
		_, _, totalBars, longestRun, histScore, err := getHistogramScore(
			in.DatasetMin, in.DatasetMax, p.Ts, 0.05, 1, 11, 24)
		if err != nil {
			o.Error = err.Error()
			out = append(out, o)
			continue
		}
		_, _, durScore, err := getDurationScore(
			in.DatasetMin, in.DatasetMax, int64(p.Ts[0]),
			int64(p.Ts[len(p.Ts)-1]), totalBars, longestRun, 6, 12)
		if err != nil {
			o.Error = err.Error()
			out = append(out, o)
			continue
		}
		score, err := getBeaconScore(
			tsScore, 0.25, dsScore, 0.25, durScore, 0.25, histScore, 0.25)
		if err != nil {
			o.Error = err.Error()
			out = append(out, o)
			continue
		}
		o.TsScore, o.DsScore, o.DurScore, o.HistScore, o.Score =
			tsScore, dsScore, durScore, histScore, score
		out = append(out, o)
	}
	blob, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, blob, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("scored %d pairs -> %s", len(out), outPath)
}
