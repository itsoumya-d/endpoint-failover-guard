package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/itsoumya-d/endpoint-failover-guard/guard"
)

func main() {
	country := flag.String("country", "sg", "Country or control pack code (sg, de, default)")
	packs := flag.String("packs", "packs", "Path to packs directory")
	cases := flag.String("eval", "testdata/eval_cases.json", "Path to benchmark eval cases JSON")
	tz := flag.String("tz", "", "IANA timezone name (defaults to TZ env or system timezone)")
	watchPath := flag.String("watch", "watch/latest.json", "Path to watch/latest.json freshness index")
	designReview := flag.String("design-review", "", "Path to design review eval cases JSON")
	flag.Parse()

	settings, err := guard.ResolveSettings(*country, *tz)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	pack, err := guard.LoadPack(settings.Country, *packs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	freshness, err := guard.CheckSourceFreshness(pack, *watchPath, settings, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if freshness.Stale {
		fmt.Fprintln(os.Stderr, freshness.Warning)
	}

	bench, err := guard.RunBenchmark(*packs, *cases)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	raw, _ := os.ReadFile(*cases)
	var items []guard.EvalCase
	_ = json.Unmarshal(raw, &items)
	rep, err := guard.EvaluateWithPack(pack, items[0].Inputs, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	out := map[string]any{"benchmark": bench, "freshness": freshness, "sample_report": rep}
	if *designReview != "" {
		drEval, err := guard.RunDesignReviewEvalForCountry(settings.Country, *packs, *designReview)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		out["design_review_eval"] = drEval
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
