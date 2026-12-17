package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

type DesignReviewSpec struct {
	ServiceName            string         `json:"service_name"`
	Owner                  string         `json:"owner"`
	DesignDocURL           string         `json:"design_doc_url"`
	RunbookURL             string         `json:"runbook_url"`
	HasThreatModel         bool           `json:"has_threat_model"`
	MaxSecretRotationDays  int            `json:"max_secret_rotation_days"`
	SLOLatencyMs           float64        `json:"slo_latency_ms"`
	HasRollbackPlan        bool           `json:"has_rollback_plan"`
	RequiresIdempotency    bool           `json:"requires_idempotency"`
	Dependencies           []string       `json:"dependencies"`
	MaxDownstreamDeps      int            `json:"max_downstream_deps"`
	UsesGenerativeAI       bool           `json:"uses_generative_ai"`
	HumanOversightReviewer string         `json:"human_oversight_reviewer"`
	AIEvalDataset          string         `json:"ai_eval_dataset"`
	HasDeterministicFallback bool         `json:"has_deterministic_fallback"`
	ReviewNotes            string         `json:"review_notes"`
	ControlInputs          []ControlInput `json:"control_inputs"`
}

type DesignReviewFinding struct {
	Pillar     string `json:"pillar"`
	ControlID  string `json:"control_id"`
	Why        string `json:"why"`
	NextAction string `json:"next_action"`
	SourceURL  string `json:"source_url,omitempty"`
}

type DesignReviewReport struct {
	ServiceName   string                `json:"service_name"`
	Country       string                `json:"country"`
	Passed        bool                  `json:"passed"`
	ChecksChecked int                   `json:"checks_checked"`
	ChecksPassed  int                   `json:"checks_passed"`
	ChecksFailed  int                   `json:"checks_failed"`
	Findings      []DesignReviewFinding `json:"findings"`
	BatchReport   BatchReport           `json:"batch_report"`
}

type DesignReviewCase struct {
	CaseID       string           `json:"case_id"`
	ExpectedPass bool             `json:"expected_pass"`
	Spec         DesignReviewSpec `json:"spec"`
}

type ReviewBenchmarkResult struct {
	TotalCases       int     `json:"total_cases"`
	BaselineMatches  int     `json:"baseline_matches"`
	GuardedMatches   int     `json:"guarded_matches"`
	Throughput1000Ms float64 `json:"throughput_1000_ms"`
}

var secretLeakPrefixes = []string{"sk_live_", "ghp_", "akia", "-----begin private key-----"}

func hasLeakedSecret(notes string) string {
	lower := strings.ToLower(notes)
	for _, p := range secretLeakPrefixes {
		if strings.Contains(lower, p) {
			return p
		}
	}
	return ""
}

// EvaluateDesignReview checks cross-cutting security, operational integrity, architectural clarity,
// AI human-oversight controls, and country operational compliance against a loaded CountryPack.
func EvaluateDesignReview(pack CountryPack, spec DesignReviewSpec, ledgerPath string) (DesignReviewReport, error) {
	if len(pack.Rules) == 0 {
		return DesignReviewReport{}, errors.New("country pack must contain rules")
	}
	if strings.TrimSpace(spec.ServiceName) == "" {
		return DesignReviewReport{}, errors.New("service_name must be non-empty")
	}
	if strings.TrimSpace(spec.Owner) == "" {
		return DesignReviewReport{}, errors.New("owner must be non-empty")
	}
	if len(spec.ControlInputs) == 0 {
		return DesignReviewReport{}, errors.New("control_inputs must be non-empty")
	}
	if math.IsNaN(spec.SLOLatencyMs) || math.IsInf(spec.SLOLatencyMs, 0) || spec.SLOLatencyMs <= 0 {
		return DesignReviewReport{}, fmt.Errorf("slo_latency_ms must be finite and > 0 (got %v)", spec.SLOLatencyMs)
	}

	batchRep, err := EvaluateWithPack(pack, spec.ControlInputs, "")
	if err != nil {
		return DesignReviewReport{}, err
	}

	rep := DesignReviewReport{ServiceName: spec.ServiceName, Country: pack.Country, BatchReport: batchRep}
	record := func(ok bool, pillar, id, why, next string) {
		rep.ChecksChecked++
		if ok {
			rep.ChecksPassed++
			return
		}
		rep.ChecksFailed++
		rep.Findings = append(rep.Findings, DesignReviewFinding{Pillar: pillar, ControlID: id, Why: why, NextAction: next})
	}

	record(spec.HasThreatModel, "security", "SEC-THREAT-MODEL", "missing signed threat model for release scope", "complete STRIDE/abuse-case threat review before rollout")
	record(spec.MaxSecretRotationDays > 0 && spec.MaxSecretRotationDays <= 90, "security", "SEC-SECRET-ROTATION", fmt.Sprintf("secret rotation %dd exceeds 90d ceiling", spec.MaxSecretRotationDays), "enforce automated credential rotation <= 90 days")
	leaked := hasLeakedSecret(spec.ReviewNotes)
	record(leaked == "", "security", "SEC-NO-INLINE-SECRETS", fmt.Sprintf("review notes contain credential marker %q", leaked), "strip credential material and store keys in KMS/secret manager")

	record(spec.SLOLatencyMs <= 400.0, "operational_integrity", "OPS-LATENCY-BUDGET", fmt.Sprintf("service p99 SLO %.1fms exceeds 400ms budget", spec.SLOLatencyMs), "lower latency budget or add regional active-active endpoints")
	record(strings.HasPrefix(strings.TrimSpace(spec.RunbookURL), "https://") && spec.HasRollbackPlan, "operational_integrity", "OPS-RUNBOOK-ROLLBACK", "missing HTTPS runbook or automated rollback procedure", "attach verified https:// runbook link and rollback step")
	record(spec.RequiresIdempotency, "operational_integrity", "OPS-IDEMPOTENCY-SAFE", "write paths lack idempotency/cursor-replay guarantee", "enforce deterministic idempotency keys across retried handlers")

	depLimit := spec.MaxDownstreamDeps
	if depLimit <= 0 {
		depLimit = 5
	}
	record(strings.HasPrefix(strings.TrimSpace(spec.DesignDocURL), "https://"), "architectural_clarity", "ARCH-DESIGN-DOC", fmt.Sprintf("design_doc_url %q must use https://", spec.DesignDocURL), "publish architecture decision record over https://")
	record(len(spec.Dependencies) <= depLimit, "architectural_clarity", "ARCH-BOUNDED-BLAST-RADIUS", fmt.Sprintf("%d downstream dependencies exceed %d blast-radius cap", len(spec.Dependencies), depLimit), "split synchronous fan-out or decouple non-critical consumers")

	if spec.UsesGenerativeAI {
		record(strings.TrimSpace(spec.HumanOversightReviewer) != "" && strings.TrimSpace(spec.AIEvalDataset) != "", "ai_oversight", "AI-HUMAN-OVERSIGHT", "generative AI workflow missing human reviewer or pinned eval dataset", "assign human oversight reviewer and attach regression eval dataset")
		record(spec.HasDeterministicFallback, "ai_oversight", "AI-DETERMINISTIC-FALLBACK", "generative AI workflow lacks fail-closed deterministic fallback", "implement rule-based or cached fallback when model validation fails")
	}

	rep.ChecksChecked += batchRep.ControlsChecked
	rep.ChecksPassed += batchRep.ControlsPassed
	rep.ChecksFailed += batchRep.ControlsFailed
	for _, r := range batchRep.Results {
		for _, f := range r.Failures {
			rep.Findings = append(rep.Findings, DesignReviewFinding{Pillar: "compliance_failover", ControlID: f.ControlID, Why: f.Why, NextAction: f.NextAction, SourceURL: f.SourceURL})
		}
	}
	rep.Passed = rep.ChecksFailed == 0

	if strings.TrimSpace(ledgerPath) != "" {
		f, err := os.OpenFile(ledgerPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return DesignReviewReport{}, fmt.Errorf("open design review ledger %q: %w", ledgerPath, err)
		}
		defer f.Close()
		line, err := json.Marshal(rep)
		if err != nil {
			return DesignReviewReport{}, err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			return DesignReviewReport{}, fmt.Errorf("write design review ledger: %w", err)
		}
	}
	return rep, nil
}

func RunDesignReviewEval(packDir, casesPath string) (ReviewBenchmarkResult, error) {
	return RunDesignReviewEvalForCountry("sg", packDir, casesPath)
}

func RunDesignReviewEvalForCountry(country, packDir, casesPath string) (ReviewBenchmarkResult, error) {
	raw, err := os.ReadFile(casesPath)
	if err != nil {
		return ReviewBenchmarkResult{}, fmt.Errorf("read design review eval cases %q: %w", casesPath, err)
	}
	var cases []DesignReviewCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		return ReviewBenchmarkResult{}, fmt.Errorf("parse design review eval cases %q: %w", casesPath, err)
	}
	if len(cases) == 0 {
		return ReviewBenchmarkResult{}, errors.New("design review eval cases must be non-empty")
	}
	pack, err := LoadPack(country, packDir)
	if err != nil {
		return ReviewBenchmarkResult{}, err
	}
	res := ReviewBenchmarkResult{TotalCases: len(cases)}
	for _, tc := range cases {
		// Naive ad-hoc review only checks primary endpoint health and latency.
		naivePass := len(tc.Spec.ControlInputs) > 0 && len(tc.Spec.ControlInputs[0].Endpoints) > 0 &&
			tc.Spec.ControlInputs[0].Endpoints[0].Healthy && tc.Spec.ControlInputs[0].Endpoints[0].LatencyMs <= 400.0
		if naivePass == tc.ExpectedPass {
			res.BaselineMatches++
		}
		rep, evalErr := EvaluateDesignReview(pack, tc.Spec, "")
		if evalErr == nil && rep.Passed == tc.ExpectedPass {
			res.GuardedMatches++
		}
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if _, err := EvaluateDesignReview(pack, cases[0].Spec, ""); err != nil {
			return ReviewBenchmarkResult{}, err
		}
	}
	res.Throughput1000Ms = float64(time.Since(start).Microseconds()) / 1000.0
	return res, nil
}
