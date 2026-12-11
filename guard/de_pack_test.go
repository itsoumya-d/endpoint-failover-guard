package guard

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUnknownCountryRejected(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	_, err := EvaluateBatch("xx", packDir, []ControlInput{{
		StreamID: "s1", Epoch: 1, HasPrivacyPolicyLink: true,
		Endpoints: []EndpointProbe{
			{URL: "https://a.internal", Healthy: true, LatencyMs: 40},
			{URL: "https://b.internal", Healthy: true, LatencyMs: 60},
		},
	}}, "")
	if err == nil {
		t.Fatal("expected clear error for unknown country pack 'xx'")
	}
	if !strings.Contains(err.Error(), "xx") {
		t.Fatalf("expected error to name unknown country 'xx', got: %v", err)
	}
}

func TestGermanyBDSG38DPOThresholds(t *testing.T) {
	// Source: https://www.gesetze-im-internet.de/bdsg_2018/__38.html
	packDir := filepath.Join("..", "packs")
	eps := []EndpointProbe{
		{URL: "https://de-1.internal", Healthy: true, LatencyMs: 50},
		{URL: "https://de-2.internal", Healthy: true, LatencyMs: 75},
	}

	belowThreshold := ControlInput{
		StreamID: "de-19-staff", Epoch: 1,
		AutomatedProcessingStaff: 19, RequiresDPIA: false, HasDesignatedDPO: false,
		HasPrivacyPolicyLink: true, BreachNotifyHours: 24, Endpoints: eps,
	}
	rep, err := EvaluateBatch("de", packDir, []ControlInput{belowThreshold}, "")
	if err != nil {
		t.Fatalf("de pack error: %v", err)
	}
	if !rep.AllPassed {
		t.Fatalf("19 automated processing staff without DPIA must not require DPO under BDSG §38(1); failures=%+v", rep.Results[0].Failures)
	}

	atThreshold := belowThreshold
	atThreshold.StreamID = "de-20-staff"
	atThreshold.AutomatedProcessingStaff = 20
	rep20, err := EvaluateBatch("de", packDir, []ControlInput{atThreshold}, "")
	if err != nil {
		t.Fatalf("de pack error: %v", err)
	}
	if rep20.AllPassed {
		t.Fatal("20 automated processing staff without designated DPO must fail BDSG §38(1)")
	}
	if !strings.Contains(rep20.Results[0].Failures[0].SourceURL, "gesetze-im-internet.de/bdsg_2018/__38.html") {
		t.Fatalf("expected BDSG §38 source_url, got %+v", rep20.Results[0].Failures)
	}

	dpiaCase := belowThreshold
	dpiaCase.StreamID = "de-dpia-small"
	dpiaCase.AutomatedProcessingStaff = 5
	dpiaCase.RequiresDPIA = true
	repDPIA, err := EvaluateBatch("de", packDir, []ControlInput{dpiaCase}, "")
	if err != nil {
		t.Fatalf("de pack error: %v", err)
	}
	if repDPIA.AllPassed {
		t.Fatal("Art. 35 DPIA processing without DPO must fail BDSG §38(1) sentence 2 regardless of staff count")
	}
}

func TestGermanyBDSG7879TransferRejectsAPEC(t *testing.T) {
	// Sources: https://www.gesetze-im-internet.de/bdsg_2018/__78.html and __79.html
	packDir := filepath.Join("..", "packs")
	eps := []EndpointProbe{
		{URL: "https://de-1.internal", Healthy: true, LatencyMs: 40},
		{URL: "https://de-2.internal", Healthy: true, LatencyMs: 65},
	}

	apecIn := ControlInput{
		StreamID: "de-xfer-apec", Epoch: 1, AutomatedProcessingStaff: 10,
		HasPrivacyPolicyLink: true, BreachNotifyHours: 12,
		CrossBorderDisclosure: true, TransferMechanism: "apec_cbpr", Endpoints: eps,
	}
	repFail, err := EvaluateBatch("de", packDir, []ControlInput{apecIn}, "")
	if err != nil {
		t.Fatalf("de pack error: %v", err)
	}
	if repFail.AllPassed {
		t.Fatal("apec_cbpr must be rejected under DE BDSG §§78-79 pack")
	}

	okIn := apecIn
	okIn.StreamID = "de-xfer-adequacy"
	okIn.TransferMechanism = "adequacy_decision"
	repOK, err := EvaluateBatch("de", packDir, []ControlInput{okIn}, "")
	if err != nil {
		t.Fatalf("de pack error: %v", err)
	}
	if !repOK.AllPassed {
		t.Fatalf("adequacy_decision should pass DE BDSG §§78-79, got failures=%+v", repOK.Results[0].Failures)
	}
}

func TestGermanyBDSG65Breach64Resilience75Retention(t *testing.T) {
	// Sources: __65.html, __64.html, __75.html on gesetze-im-internet.de/bdsg_2018/
	packDir := filepath.Join("..", "packs")
	eps := []EndpointProbe{
		{URL: "https://de-1.internal", Healthy: true, LatencyMs: 45},
		{URL: "https://de-2.internal", Healthy: true, LatencyMs: 70},
	}

	unnotified := ControlInput{
		StreamID: "de-breach-unnotified", Epoch: 1, AutomatedProcessingStaff: 15,
		HasPrivacyPolicyLink: true, BreachNotifyHours: 24, BreachAffectedIndividuals: 50,
		SupervisoryNotified: false, Endpoints: eps,
	}
	if rep, err := EvaluateBatch("de", packDir, []ControlInput{unnotified}, ""); err != nil || rep.AllPassed {
		t.Fatalf("expected unnotified DE breach to fail BDSG §65, err=%v rep=%+v", err, rep)
	}

	retentionExpired := ControlInput{
		StreamID: "de-retention", Epoch: 2, AutomatedProcessingStaff: 15,
		HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
		PersonalDataRetentionExpired: true, Endpoints: eps,
	}
	if rep, err := EvaluateBatch("de", packDir, []ControlInput{retentionExpired}, ""); err != nil || rep.AllPassed {
		t.Fatalf("expected expired retention record to fail BDSG §75, err=%v rep=%+v", err, rep)
	}

	singleEndpoint := ControlInput{
		StreamID: "de-single-ep", Epoch: 3, AutomatedProcessingStaff: 15,
		HasPrivacyPolicyLink: true, BreachNotifyHours: 24,
		Endpoints: []EndpointProbe{{URL: "https://only-one.internal", Healthy: true, LatencyMs: 30}},
	}
	if rep, err := EvaluateBatch("de", packDir, []ControlInput{singleEndpoint}, ""); err != nil || rep.AllPassed {
		t.Fatalf("expected single endpoint to fail BDSG §64 resilience quorum, err=%v rep=%+v", err, rep)
	}
}

func TestGermanyObligationsEval10Of10(t *testing.T) {
	packDir := filepath.Join("..", "packs")
	casesPath := filepath.Join("..", "testdata", "de_obligations_eval.json")
	bench, err := RunBenchmark(packDir, casesPath)
	if err != nil {
		t.Fatalf("DE benchmark failed: %v", err)
	}
	if bench.TotalCases != 10 || bench.GuardedMatches != 10 {
		t.Fatalf("expected 10/10 DE benchmark matches, got %+v", bench)
	}
	if bench.BaselineMatches >= bench.GuardedMatches {
		t.Fatalf("expected guarded (%d) to beat baseline (%d)", bench.GuardedMatches, bench.BaselineMatches)
	}
}
