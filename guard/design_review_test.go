package guard

import (
	"math"
	"path/filepath"
	"testing"
)

func compliantDesignSpec() DesignReviewSpec {
	return DesignReviewSpec{
		ServiceName:            "onboarding-kyc-router",
		Owner:                  "platform-core",
		DesignDocURL:           "https://docs.example.internal/adr/001",
		RunbookURL:             "https://docs.example.internal/runbook/001",
		HasThreatModel:         true,
		MaxSecretRotationDays:  90,
		SLOLatencyMs:           250,
		HasRollbackPlan:        true,
		RequiresIdempotency:    true,
		Dependencies:           []string{"ledger-svc", "risk-api"},
		MaxDownstreamDeps:      4,
		UsesGenerativeAI:       true,
		HumanOversightReviewer: "lead-architect",
		AIEvalDataset:          "testdata/kyc_eval_v1.json",
		HasDeterministicFallback: true,
		ReviewNotes:            "Reviewed by architecture group",
		ControlInputs: []ControlInput{{
			StreamID: "kyc-sg-1", Epoch: 1, HasDesignatedDPO: true, HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
			Endpoints: []EndpointProbe{{URL: "https://sg-1.internal", Healthy: true, LatencyMs: 90}, {URL: "https://sg-2.internal", Healthy: true, LatencyMs: 140}},
		}},
	}
}

func TestDesignReviewNormalPassAndLedgerWritten(t *testing.T) {
	pack, err := LoadPack("sg", filepath.Join("..", "packs"))
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}
	ledger := filepath.Join(t.TempDir(), "design_reviews.jsonl")
	rep, err := EvaluateDesignReview(pack, compliantDesignSpec(), ledger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.Passed || rep.ChecksFailed != 0 || rep.ChecksChecked < 8 {
		t.Fatalf("expected passing report, got passed=%v failed=%d checked=%d findings=%+v", rep.Passed, rep.ChecksFailed, rep.ChecksChecked, rep.Findings)
	}
}

func TestDesignReviewEmptyInputRejected(t *testing.T) {
	pack, _ := LoadPack("sg", filepath.Join("..", "packs"))
	spec := compliantDesignSpec()
	spec.ServiceName = "   "
	if _, err := EvaluateDesignReview(pack, spec, ""); err == nil {
		t.Fatal("expected error for empty service_name")
	}
	spec2 := compliantDesignSpec()
	spec2.ControlInputs = nil
	if _, err := EvaluateDesignReview(pack, spec2, ""); err == nil {
		t.Fatal("expected error for empty control_inputs")
	}
	if _, err := EvaluateDesignReview(CountryPack{}, compliantDesignSpec(), ""); err == nil {
		t.Fatal("expected error for empty country pack")
	}
}

func TestDesignReviewMalformedInputAndSecretLeakRejected(t *testing.T) {
	pack, _ := LoadPack("sg", filepath.Join("..", "packs"))
	bad := compliantDesignSpec()
	bad.DesignDocURL = "http://insecure.example.internal/adr"
	bad.SLOLatencyMs = math.NaN()
	if _, err := EvaluateDesignReview(pack, bad, ""); err == nil {
		t.Fatal("expected error on NaN slo_latency_ms")
	}
	bad.SLOLatencyMs = 200
	bad.ReviewNotes = "temporary key sk_live_abc123embedded must not ship"
	rep, err := EvaluateDesignReview(pack, bad, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Passed || rep.ChecksFailed < 2 {
		t.Fatalf("expected malformed URL and secret token findings, got %+v", rep)
	}
}

func TestDesignReviewBoundaryValues(t *testing.T) {
	pack, _ := LoadPack("sg", filepath.Join("..", "packs"))
	atEdge := compliantDesignSpec()
	atEdge.MaxSecretRotationDays = 90
	atEdge.SLOLatencyMs = 400.0
	atEdge.Dependencies = []string{"a", "b", "c", "d"}
	rep, err := EvaluateDesignReview(pack, atEdge, "")
	if err != nil || !rep.Passed {
		t.Fatalf("expected exact boundary values (90d, 400ms, 4 deps) to pass, err=%v rep=%+v", err, rep)
	}
	over := atEdge
	over.MaxSecretRotationDays = 91
	over.SLOLatencyMs = 400.1
	over.HasDeterministicFallback = false
	repOver, err := EvaluateDesignReview(pack, over, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if repOver.Passed || repOver.ChecksFailed != 3 {
		t.Fatalf("expected exactly 3 boundary failures, got %d findings=%+v", repOver.ChecksFailed, repOver.Findings)
	}
}

func TestDesignReviewDependencyFailureUnwritableLedgerAndMissingCases(t *testing.T) {
	pack, _ := LoadPack("sg", filepath.Join("..", "packs"))
	badLedger := filepath.Join(t.TempDir(), "missing_dir", "evidence.jsonl")
	if _, err := EvaluateDesignReview(pack, compliantDesignSpec(), badLedger); err == nil {
		t.Fatal("expected error for unwritable ledger directory")
	}
	if _, err := RunDesignReviewEval(filepath.Join("..", "packs"), filepath.Join("..", "testdata", "nonexistent.json")); err == nil {
		t.Fatal("expected error for missing eval cases file")
	}
}

func TestDesignReviewPropertyAndEvalBenchmark6Of6(t *testing.T) {
	pack, _ := LoadPack("sg", filepath.Join("..", "packs"))
	bad := compliantDesignSpec()
	bad.HasThreatModel = false
	bad.HasRollbackPlan = false
	bad.HumanOversightReviewer = ""
	r1, err1 := EvaluateDesignReview(pack, bad, "")
	r2, err2 := EvaluateDesignReview(pack, bad, "")
	if err1 != nil || err2 != nil {
		t.Fatalf("unexpected errors: %v %v", err1, err2)
	}
	if r1.ChecksPassed+r1.ChecksFailed != r1.ChecksChecked || len(r1.Findings) != r1.ChecksFailed || len(r1.Findings) != len(r2.Findings) {
		t.Fatalf("count invariant broken: %+v", r1)
	}
	for i, f := range r1.Findings {
		if f.ControlID == "" || f.Pillar == "" || f.Why == "" || f.NextAction == "" {
			t.Fatalf("finding %d missing required fields: %+v", i, f)
		}
		if r2.Findings[i].ControlID != f.ControlID {
			t.Fatalf("findings not deterministic between runs: %+v vs %+v", r1.Findings, r2.Findings)
		}
	}
	res, err := RunDesignReviewEval(filepath.Join("..", "packs"), filepath.Join("..", "testdata", "design_review_eval.json"))
	if err != nil {
		t.Fatalf("eval error: %v", err)
	}
	if res.TotalCases != 6 || res.BaselineMatches != 1 || res.GuardedMatches != 6 {
		t.Fatalf("expected 6 cases, naive 1/6, guarded 6/6, got %+v", res)
	}
}
