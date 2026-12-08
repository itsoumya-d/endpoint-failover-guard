package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalFailoverAndBenchmark12Of12(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	casesPath := filepath.Join("..", "testdata", "eval_cases.json")
	ledgerPath := filepath.Join(t.TempDir(), "evidence.jsonl")

	in := ControlInput{
		StreamID:             "eth-beacon-sg",
		Epoch:                4201,
		HasDesignatedDPO:     true,
		HasPrivacyPolicyLink: true,
		BreachNotifyHours:    48,
		Endpoints: []EndpointProbe{
			{URL: "https://primary.rpc.internal", Healthy: true, LatencyMs: 520.0},
			{URL: "https://backup-1.rpc.internal", Healthy: true, LatencyMs: 118.0},
			{URL: "https://backup-2.rpc.internal", Healthy: true, LatencyMs: 195.0},
		},
	}
	rep, err := EvaluateBatch("sg", packDir, []ControlInput{in}, ledgerPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.AllPassed {
		t.Fatalf("expected pass, got failures: %+v", rep.Results[0].Failures)
	}
	if rep.Results[0].SelectedEndpoint != "https://backup-1.rpc.internal" {
		t.Fatalf("expected lowest-latency failover backup-1, got %s", rep.Results[0].SelectedEndpoint)
	}

	bench, err := RunBenchmark(packDir, casesPath)
	if err != nil {
		t.Fatalf("benchmark error: %v", err)
	}
	if bench.TotalCases != 12 || bench.BaselineMatches != 0 || bench.GuardedMatches != 12 {
		t.Fatalf("unexpected benchmark: %+v", bench)
	}
	if bench.Throughput1000Ms > 50.0 {
		t.Fatalf("expected sub-50ms for 1000 evaluations, got %.3fms", bench.Throughput1000Ms)
	}
}

func TestEmptyInputRejected(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	if _, err := EvaluateBatch("", packDir, []ControlInput{{StreamID: "s1"}}, ""); err == nil {
		t.Fatal("expected error on empty country")
	}
	if _, err := EvaluateBatch("sg", packDir, nil, ""); err == nil {
		t.Fatal("expected error on empty inputs slice")
	}
	if _, _, err := SelectHealthyEndpoint(nil, 400.0, true); err == nil {
		t.Fatal("expected error on empty endpoints")
	}
}

func TestMalformedEndpointAndReplayRejected(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	_, _, err := SelectHealthyEndpoint([]EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: -5}}, 400.0, true)
	if err == nil {
		t.Fatal("expected negative latency error")
	}
	plainIn := ControlInput{
		StreamID: "s-plain", Epoch: 10, HasDesignatedDPO: true, HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
		Endpoints: []EndpointProbe{
			{URL: "http://insecure.rpc.internal", Healthy: true, LatencyMs: 20},
			{URL: "http://insecure2.rpc.internal", Healthy: true, LatencyMs: 30},
		},
	}
	rep, err := EvaluateBatch("sg", packDir, []ControlInput{plainIn}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.AllPassed || len(rep.Results[0].Failures) == 0 {
		t.Fatalf("expected TLS rejection failure, got %+v", rep)
	}

	dup := ControlInput{
		StreamID: "s-dup", Epoch: 99, HasDesignatedDPO: true, HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
		Endpoints: []EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: 50}, {URL: "https://b.internal", Healthy: true, LatencyMs: 80}},
	}
	dupRep, err := EvaluateBatch("sg", packDir, []ControlInput{dup, dup}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dupRep.AllPassed || dupRep.Results[1].Failures[0].ControlID != "REPLAY-DUPLICATE-EPOCH" {
		t.Fatalf("expected duplicate epoch replay block on item 2, got %+v", dupRep.Results[1])
	}
}

func TestBoundaryLatencyAndBreachHours(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	atBound := ControlInput{
		StreamID: "edge", Epoch: 1, HasDesignatedDPO: true, HasPrivacyPolicyLink: true, BreachNotifyHours: 72,
		Endpoints: []EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: 400.0}, {URL: "https://b.internal", Healthy: true, LatencyMs: 400.0}},
	}
	okRep, err := EvaluateBatch("sg", packDir, []ControlInput{atBound}, "")
	if err != nil || !okRep.AllPassed {
		t.Fatalf("expected 72h & 400ms boundaries to pass, got err=%v rep=%+v", err, okRep)
	}

	over := atBound
	over.Epoch = 2
	over.BreachNotifyHours = 73
	over.Endpoints = []EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: 400.1}, {URL: "https://b.internal", Healthy: true, LatencyMs: 400.1}}
	badRep, err := EvaluateBatch("sg", packDir, []ControlInput{over}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if badRep.AllPassed || len(badRep.Results[0].Failures) < 2 {
		t.Fatalf("expected both 73h breach and 400.1ms quorum failures, got %+v", badRep.Results[0].Failures)
	}
}

func TestDependencyMissingOrUnknownCountryPack(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	valid := []ControlInput{{StreamID: "s", Epoch: 1, HasDesignatedDPO: true, HasPrivacyPolicyLink: true, BreachNotifyHours: 12, Endpoints: []EndpointProbe{{URL: "https://a", Healthy: true, LatencyMs: 10}, {URL: "https://b", Healthy: true, LatencyMs: 20}}}}
	if _, err := EvaluateBatch("xx", packDir, valid, ""); err == nil {
		t.Fatal("expected error for unknown country pack")
	}
	if _, err := EvaluateBatch("sg", filepath.Join(t.TempDir(), "missing"), valid, ""); err == nil {
		t.Fatal("expected error for missing packs directory")
	}
	badLedger := filepath.Join(t.TempDir(), "missing_dir", "sub", "evidence.jsonl")
	if _, err := EvaluateBatch("sg", packDir, valid, badLedger); err == nil {
		t.Fatal("expected error for unwritable ledger directory")
	} else if !os.IsNotExist(err) && err.Error() == "" {
		t.Fatalf("expected wrapped ledger error, got %v", err)
	}
}

func TestInvariantDeterminismAndControlCount(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	in := []ControlInput{{
		StreamID: "inv", Epoch: 7, HasDesignatedDPO: false, HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
		Endpoints: []EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: 50}, {URL: "https://b.internal", Healthy: true, LatencyMs: 60}},
	}}
	a, err := EvaluateBatch("sg", packDir, in, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	b, err := EvaluateBatch("sg", packDir, in, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.ControlsChecked != b.ControlsChecked || a.ControlsPassed != b.ControlsPassed {
		t.Fatalf("non-deterministic control counts: %+v vs %+v", a, b)
	}
	if a.ControlsChecked != a.ControlsPassed+a.ControlsFailed {
		t.Fatalf("conservation failed: %+v", a)
	}
}

func TestSGPDPAObligationsWorkedCases(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	casesPath := filepath.Join("..", "testdata", "sg_obligations_eval.json")
	bench, err := RunBenchmark(packDir, casesPath)
	if err != nil {
		t.Fatalf("sg obligations benchmark error: %v", err)
	}
	if bench.TotalCases != 10 || bench.GuardedMatches != 10 {
		t.Fatalf("expected 10/10 SG PDPA obligations matched, got %+v", bench)
	}

	pack, err := LoadPack("sg", packDir)
	if err != nil {
		t.Fatalf("load sg pack: %v", err)
	}
	if len(pack.Rules) < 5 {
		t.Fatalf("expected >= 5 official SG rules in packs/sg/rules.json, got %d", len(pack.Rules))
	}

	// Official source: https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach
	underScale := ControlInput{
		StreamID: "sg-under-500", Epoch: 1, HasDesignatedDPO: true, HasPrivacyPolicyLink: true,
		BreachNotifyHours: 48, BreachAffectedIndividuals: 499, BreachSignificantHarm: false, PDPCNotified: false,
		Endpoints: []EndpointProbe{{URL: "https://a.internal", Healthy: true, LatencyMs: 50}, {URL: "https://b.internal", Healthy: true, LatencyMs: 60}},
	}
	if rep, err := EvaluateBatch("sg", packDir, []ControlInput{underScale}, ""); err != nil || !rep.AllPassed {
		t.Fatalf("499 non-harm breach should pass without PDPC notification, got err=%v rep=%+v", err, rep)
	}

	atScale := underScale
	atScale.Epoch = 2
	atScale.BreachAffectedIndividuals = 700
	if rep, err := EvaluateBatch("sg", packDir, []ControlInput{atScale}, ""); err != nil || rep.AllPassed {
		t.Fatalf("700-individual unnotified breach must fail PDPC obligation, got err=%v rep=%+v", err, rep)
	}

	// Official source: https://www.pdpc.gov.sg/data-protection-obligations
	badTransfer := underScale
	badTransfer.Epoch = 3
	badTransfer.BreachAffectedIndividuals = 0
	badTransfer.CrossBorderDisclosure = true
	badTransfer.TransferMechanism = "unverified"
	if rep, err := EvaluateBatch("sg", packDir, []ControlInput{badTransfer}, ""); err != nil || rep.AllPassed {
		t.Fatalf("cross-border transfer without comparable protection safeguard must fail, got err=%v rep=%+v", err, rep)
	}

	expired := underScale
	expired.Epoch = 4
	expired.BreachAffectedIndividuals = 0
	expired.PersonalDataRetentionExpired = true
	if rep, err := EvaluateBatch("sg", packDir, []ControlInput{expired}, ""); err != nil || rep.AllPassed {
		t.Fatalf("expired personal data retention must fail PDPA Retention Limitation, got err=%v rep=%+v", err, rep)
	}
}
