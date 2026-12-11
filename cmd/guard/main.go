package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/itsoumya-d/endpoint-failover-guard/guard"
)

func main() {
	country := flag.String("country", "sg", "Country or control pack code (sg, de, default)")
	packs := flag.String("packs", "packs", "Path to packs directory")
	cases := flag.String("eval", "testdata/eval_cases.json", "Path to benchmark eval cases JSON")
	flag.Parse()

	bench, err := guard.RunBenchmark(*packs, *cases)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	raw, _ := os.ReadFile(*cases)
	var items []guard.EvalCase
	_ = json.Unmarshal(raw, &items)
	rep, err := guard.EvaluateBatch(*country, *packs, items[0].Inputs, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	out := map[string]any{"benchmark": bench, "sample_report": rep}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
