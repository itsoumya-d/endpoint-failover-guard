package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type EndpointProbe struct {
	URL       string  `json:"url"`
	Healthy   bool    `json:"healthy"`
	LatencyMs float64 `json:"latency_ms"`
}

type ControlInput struct {
	StreamID                     string          `json:"stream_id"`
	Epoch                        int64           `json:"epoch"`
	HasDesignatedDPO             bool            `json:"has_designated_dpo"`
	AutomatedProcessingStaff     int             `json:"automated_processing_staff"`
	RequiresDPIA                 bool            `json:"requires_dpia"`
	HasPrivacyPolicyLink         bool            `json:"has_privacy_policy_link"`
	BreachNotifyHours            int             `json:"breach_notify_hours"`
	BreachAffectedIndividuals    int             `json:"breach_affected_individuals"`
	BreachSignificantHarm        bool            `json:"breach_significant_harm"`
	PDPCNotified                 bool            `json:"pdpc_notified"`
	SupervisoryNotified          bool            `json:"supervisory_notified"`
	PersonalDataRetentionExpired bool            `json:"personal_data_retention_expired"`
	CrossBorderDisclosure        bool            `json:"cross_border_disclosure"`
	TransferMechanism            string          `json:"transfer_mechanism"`
	Endpoints                    []EndpointProbe `json:"endpoints"`
}

type RuleSpec struct {
	ID        string         `json:"id"`
	Decides   string         `json:"decides"`
	Values    map[string]any `json:"values"`
	SourceURL string         `json:"source_url"`
	CheckedOn string         `json:"checked_on"`
}

type CountryPack struct {
	Country   string     `json:"country"`
	Name      string     `json:"name"`
	RulesAsOf string     `json:"rules_as_of"`
	Rules     []RuleSpec `json:"rules"`
}

type ControlFailure struct {
	ControlID  string `json:"control_id"`
	Why        string `json:"why"`
	NextAction string `json:"next_action"`
	SourceURL  string `json:"source_url"`
}

type ItemResult struct {
	StreamID         string           `json:"stream_id"`
	Epoch            int64            `json:"epoch"`
	Passed           bool             `json:"passed"`
	SelectedEndpoint string           `json:"selected_endpoint"`
	Failures         []ControlFailure `json:"failures"`
}

type BatchReport struct {
	Country         string       `json:"country"`
	RulesAsOf       string       `json:"rules_as_of"`
	AllPassed       bool         `json:"all_passed"`
	ControlsChecked int          `json:"controls_checked"`
	ControlsPassed  int          `json:"controls_passed"`
	ControlsFailed  int          `json:"controls_failed"`
	Results         []ItemResult `json:"results"`
}

type EvalCase struct {
	CaseID       string         `json:"case_id"`
	Country      string         `json:"country"`
	ExpectedPass bool           `json:"expected_pass"`
	Inputs       []ControlInput `json:"inputs"`
}

type BenchmarkResult struct {
	TotalCases       int     `json:"total_cases"`
	BaselineMatches  int     `json:"baseline_matches"`
	GuardedMatches   int     `json:"guarded_matches"`
	Throughput1000Ms float64 `json:"throughput_1000_ms"`
}

func LoadPack(country, packDir string) (CountryPack, error) {
	c := strings.TrimSpace(strings.ToLower(country))
	if c == "" {
		return CountryPack{}, errors.New("country must be non-empty")
	}
	path := filepath.Join(packDir, c, "rules.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return CountryPack{}, fmt.Errorf("unknown or unreadable country pack %q: %w", c, err)
	}
	var pack CountryPack
	if err := json.Unmarshal(raw, &pack); err != nil {
		return CountryPack{}, fmt.Errorf("malformed rules pack %q: %w", path, err)
	}
	if len(pack.Rules) == 0 {
		return CountryPack{}, fmt.Errorf("rules pack %q has no rules", path)
	}
	return pack, nil
}

func SelectHealthyEndpoint(endpoints []EndpointProbe, maxLatencyMs float64, requireTLS bool) (EndpointProbe, []EndpointProbe, error) {
	if len(endpoints) == 0 {
		return EndpointProbe{}, nil, errors.New("endpoints must be non-empty")
	}
	candidates := make([]EndpointProbe, 0, len(endpoints))
	for _, ep := range endpoints {
		u := strings.TrimSpace(ep.URL)
		if u == "" {
			return EndpointProbe{}, nil, errors.New("endpoint url must be non-empty")
		}
		if math.IsNaN(ep.LatencyMs) || math.IsInf(ep.LatencyMs, 0) || ep.LatencyMs < 0 {
			return EndpointProbe{}, nil, fmt.Errorf("invalid endpoint latency_ms: %v", ep.LatencyMs)
		}
		isTLS := strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "wss://")
		if requireTLS && !isTLS {
			continue
		}
		if ep.Healthy && ep.LatencyMs <= maxLatencyMs {
			candidates = append(candidates, ep)
		}
	}
	if len(candidates) == 0 {
		return EndpointProbe{}, nil, errors.New("no healthy endpoint satisfies TLS and latency constraints")
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].LatencyMs < candidates[j].LatencyMs
	})
	return candidates[0], candidates, nil
}

func EvaluateBatch(country, packDir string, inputs []ControlInput, ledgerPath string) (BatchReport, error) {
	pack, err := LoadPack(country, packDir)
	if err != nil {
		return BatchReport{}, err
	}
	return EvaluateWithPack(pack, inputs, ledgerPath)
}

func evalDPOPolicy(rule RuleSpec, item ControlInput) (bool, string, string) {
	reqLink := true
	if v, ok := rule.Values["require_privacy_policy_link"].(bool); ok {
		reqLink = v
	}
	if reqLink && !item.HasPrivacyPolicyLink {
		return false, "missing designated DPO or privacy policy disclosure", "register DPO contact and enable privacy policy link"
	}
	requireDPO := true
	if v, ok := rule.Values["require_designated_dpo"].(bool); ok {
		requireDPO = v
	}
	if !requireDPO {
		if thresh, ok := rule.Values["dpo_staff_threshold"].(float64); ok && item.AutomatedProcessingStaff >= int(thresh) {
			requireDPO = true
		}
		if dpiaReq, ok := rule.Values["always_require_for_dpia"].(bool); ok && dpiaReq && item.RequiresDPIA {
			requireDPO = true
		}
	}
	if requireDPO && !item.HasDesignatedDPO {
		return false, "missing designated DPO for applicable statutory threshold", "register DPO contact and enable privacy policy link"
	}
	return true, "", ""
}

func evalTransferRule(rule RuleSpec, item ControlInput) (bool, string, string) {
	if !item.CrossBorderDisclosure {
		return true, "", ""
	}
	mech := strings.ToLower(strings.TrimSpace(item.TransferMechanism))
	rawAllowed, _ := rule.Values["allowed_transfer_mechanisms"].([]any)
	for _, v := range rawAllowed {
		if s, ok := v.(string); ok && strings.ToLower(strings.TrimSpace(s)) == mech && mech != "" {
			return true, "", ""
		}
	}
	return false, fmt.Sprintf("cross-border transfer lacks country-approved safeguard (got %q)", mech), "configure an allowed safeguard mechanism for the selected country pack"
}

func EvaluateWithPack(pack CountryPack, inputs []ControlInput, ledgerPath string) (BatchReport, error) {
	if len(pack.Rules) == 0 {
		return BatchReport{}, errors.New("country pack must contain rules")
	}
	if len(inputs) == 0 {
		return BatchReport{}, errors.New("inputs must be non-empty")
	}
	seen := make(map[string]struct{}, len(inputs))
	report := BatchReport{Country: pack.Country, RulesAsOf: pack.RulesAsOf, AllPassed: true}

	for _, item := range inputs {
		if strings.TrimSpace(item.StreamID) == "" {
			return BatchReport{}, errors.New("stream_id must be non-empty")
		}
		var failures []ControlFailure
		cursorKey := fmt.Sprintf("%s:%d", item.StreamID, item.Epoch)
		_, replayed := seen[cursorKey]
		seen[cursorKey] = struct{}{}

		// Control 1: Replay deduplication
		report.ControlsChecked++
		if replayed {
			report.ControlsFailed++
			failures = append(failures, ControlFailure{
				ControlID: "REPLAY-DUPLICATE-EPOCH", Why: "epoch already committed for stream", NextAction: "advance cursor past last committed epoch",
			})
		} else {
			report.ControlsPassed++
		}

		selectedURL := ""
		for _, rule := range pack.Rules {
			report.ControlsChecked++
			passed := true
			why := ""
			next := ""
			switch {
			case strings.Contains(rule.ID, "DPO-POLICY"):
				passed, why, next = evalDPOPolicy(rule, item)
			case strings.Contains(rule.ID, "BREACH-NOTIFY"):
				maxH := 72
				if v, ok := rule.Values["max_breach_notify_hours"].(float64); ok {
					maxH = int(v)
				}
				scaleThreshold := 500
				if v, ok := rule.Values["significant_scale_threshold"].(float64); ok {
					scaleThreshold = int(v)
				}
				harmTrigger := true
				if v, ok := rule.Values["significant_harm_trigger"].(bool); ok {
					harmTrigger = v
				}
				notifiable := (item.BreachAffectedIndividuals >= scaleThreshold) || (harmTrigger && item.BreachSignificantHarm)
				authorityNotified := item.SupervisoryNotified || item.PDPCNotified
				if item.BreachNotifyHours > maxH || item.BreachNotifyHours < 0 {
					passed = false
					why = fmt.Sprintf("breach notify SLA %dh exceeds %dh", item.BreachNotifyHours, maxH)
					next = "lower automated breach escalation SLA to <=72h"
				} else if notifiable && !authorityNotified {
					passed = false
					why = fmt.Sprintf("notifiable breach (affected=%d, significant_harm=%v) not notified to supervisory authority", item.BreachAffectedIndividuals, item.BreachSignificantHarm)
					next = "notify supervisory authority within SLA when notifiable threshold is met"
				}
			case strings.Contains(rule.ID, "RETENTION-LIMIT"):
				enforce, _ := rule.Values["enforce_retention_expiry"].(bool)
				if enforce && item.PersonalDataRetentionExpired {
					passed = false
					why = "personal data retained past business or legal necessity"
					next = "purge or anonymise expired personal data records"
				}
			case strings.Contains(rule.ID, "TRANSFER-LIMIT"):
				passed, why, next = evalTransferRule(rule, item)
			case strings.Contains(rule.ID, "FAILOVER-QUORUM"):
				maxLat := 400.0
				minH := 2
				reqTLS := true
				if v, ok := rule.Values["max_endpoint_latency_ms"].(float64); ok {
					maxLat = v
				}
				if v, ok := rule.Values["min_healthy_endpoints"].(float64); ok {
					minH = int(v)
				}
				if v, ok := rule.Values["require_tls"].(bool); ok {
					reqTLS = v
				}
				best, healthy, selErr := SelectHealthyEndpoint(item.Endpoints, maxLat, reqTLS)
				if selErr != nil {
					passed = false
					why = selErr.Error()
					next = "add TLS healthy standby endpoints within 400ms"
				} else {
					selectedURL = best.URL
					if len(healthy) < minH {
						passed = false
						why = fmt.Sprintf("only %d healthy TLS endpoints (< %d quorum)", len(healthy), minH)
						next = "provision redundant standby TLS endpoint"
					}
				}
			}
			if passed {
				report.ControlsPassed++
			} else {
				report.ControlsFailed++
				failures = append(failures, ControlFailure{ControlID: rule.ID, Why: why, NextAction: next, SourceURL: rule.SourceURL})
			}
		}
		itemPassed := len(failures) == 0
		if !itemPassed {
			report.AllPassed = false
		}
		report.Results = append(report.Results, ItemResult{StreamID: item.StreamID, Epoch: item.Epoch, Passed: itemPassed, SelectedEndpoint: selectedURL, Failures: failures})
	}

	if strings.TrimSpace(ledgerPath) != "" {
		f, err := os.OpenFile(ledgerPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return BatchReport{}, fmt.Errorf("open evidence ledger %q: %w", ledgerPath, err)
		}
		defer f.Close()
		line, err := json.Marshal(report)
		if err != nil {
			return BatchReport{}, err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			return BatchReport{}, fmt.Errorf("write evidence ledger: %w", err)
		}
	}
	return report, nil
}

func RunBenchmark(packDir, casesPath string) (BenchmarkResult, error) {
	raw, err := os.ReadFile(casesPath)
	if err != nil {
		return BenchmarkResult{}, err
	}
	var cases []EvalCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		return BenchmarkResult{}, err
	}
	res := BenchmarkResult{TotalCases: len(cases)}
	for _, tc := range cases {
		// Naive unguarded baseline only checks primary Endpoints[0] is healthy and <400ms.
		naivePass := len(tc.Inputs) > 0 && len(tc.Inputs[0].Endpoints) > 0 && tc.Inputs[0].Endpoints[0].Healthy && tc.Inputs[0].Endpoints[0].LatencyMs <= 400.0
		if naivePass == tc.ExpectedPass {
			res.BaselineMatches++
		}
		rep, err := EvaluateBatch(tc.Country, packDir, tc.Inputs, "")
		if err == nil && rep.AllPassed == tc.ExpectedPass {
			res.GuardedMatches++
		}
	}
	sgPack, err := LoadPack(cases[0].Country, packDir)
	if err != nil {
		return BenchmarkResult{}, err
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if _, err := EvaluateWithPack(sgPack, cases[0].Inputs, ""); err != nil {
			return BenchmarkResult{}, err
		}
	}
	res.Throughput1000Ms = float64(time.Since(start).Microseconds()) / 1000.0
	return res, nil
}
