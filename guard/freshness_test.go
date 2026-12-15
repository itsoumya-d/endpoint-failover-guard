package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveSettingsDefaultSystemAndExplicitTZ(t *testing.T) {
	def, err := ResolveSettings("sg", "")
	if err != nil {
		t.Fatalf("expected default system timezone to resolve cleanly, got %v", err)
	}
	if def.Country != "sg" || def.Location == nil || strings.TrimSpace(def.TimeZone) == "" {
		t.Fatalf("unexpected default settings: %+v", def)
	}

	explicit, err := ResolveSettings(" DE ", "Asia/Singapore")
	if err != nil {
		t.Fatalf("expected explicit timezone to resolve cleanly, got %v", err)
	}
	if explicit.Country != "de" || explicit.TimeZone != "Asia/Singapore" {
		t.Fatalf("unexpected normalized settings: %+v", explicit)
	}

	if _, err := ResolveSettings("sg", "Invalid/Nowhere_TZ"); err == nil {
		t.Fatal("expected error for invalid IANA timezone")
	}
	if _, err := ResolveSettings("   ", "UTC"); err == nil {
		t.Fatal("expected error for empty country")
	}
}

func TestCheckSourceFreshnessWarnsWhenStale(t *testing.T) {
	dir := t.TempDir()
	watchPath := filepath.Join(dir, "latest.json")
	watchJSON := `{
  "pdpc-data-protection-obligations": {
    "country": "sg",
    "url": "https://www.pdpc.gov.sg/data-protection-obligations",
    "hash": "abc",
    "checked_on": "2026-12-15",
    "changed_on": "2026-12-15",
    "preview": []
  }
}`
	if err := os.WriteFile(watchPath, []byte(watchJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	pack := CountryPack{
		Country:   "sg",
		Name:      "Singapore",
		RulesAsOf: "2026-12-08",
		Rules: []RuleSpec{
			{ID: "SG-PDPC-DPO-POLICY", SourceURL: "https://www.pdpc.gov.sg/data-protection-obligations"},
		},
	}
	settings, err := ResolveSettings("sg", "Asia/Singapore")
	if err != nil {
		t.Fatal(err)
	}
	st, err := CheckSourceFreshness(pack, watchPath, settings, time.Date(2026, 12, 15, 9, 0, 0, 0, settings.Location))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !st.Stale || st.NewestSourceDate != "2026-12-15" || !strings.Contains(st.Warning, "2026-12-08") {
		t.Fatalf("expected stale warning for sg rules_as_of 2026-12-08 vs 2026-12-15, got %+v", st)
	}
}

func TestCheckSourceFreshnessFreshAndCountryScoped(t *testing.T) {
	dir := t.TempDir()
	watchPath := filepath.Join(dir, "latest.json")
	watchJSON := `{
  "pdpc-data-protection-obligations": {
    "country": "sg",
    "url": "https://www.pdpc.gov.sg/data-protection-obligations",
    "hash": "abc",
    "checked_on": "2026-12-15",
    "changed_on": "2026-12-15"
  },
  "de-bdsg-38-dpo": {
    "country": "de",
    "url": "https://www.gesetze-im-internet.de/bdsg_2018/__38.html",
    "hash": "def",
    "checked_on": "2026-12-20",
    "changed_on": "2026-12-20"
  }
}`
	if err := os.WriteFile(watchPath, []byte(watchJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	pack := CountryPack{
		Country:   "sg",
		Name:      "Singapore",
		RulesAsOf: "2026-12-15",
		Rules: []RuleSpec{
			{ID: "SG-PDPC-DPO-POLICY", SourceURL: "https://www.pdpc.gov.sg/data-protection-obligations"},
		},
	}
	settings, err := ResolveSettings("sg", "Asia/Singapore")
	if err != nil {
		t.Fatal(err)
	}
	st, err := CheckSourceFreshness(pack, watchPath, settings, time.Date(2026, 12, 20, 12, 0, 0, 0, settings.Location))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.Stale || st.Warning != "" || st.NewestSourceDate != "2026-12-15" {
		t.Fatalf("expected fresh sg pack (ignoring de 2026-12-20 change), got %+v", st)
	}
}

func TestCheckSourceFreshnessHandlesMissingAndMalformedWatch(t *testing.T) {
	dir := t.TempDir()
	settings, err := ResolveSettings("sg", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	pack := CountryPack{Country: "sg", RulesAsOf: "2026-12-08"}

	missingStatus, err := CheckSourceFreshness(pack, filepath.Join(dir, "missing.json"), settings, time.Now())
	if err != nil {
		t.Fatalf("expected non-fatal missing status, got error: %v", err)
	}
	if missingStatus.WatchAvailable || missingStatus.Stale {
		t.Fatalf("expected WatchAvailable=false and Stale=false on missing file, got %+v", missingStatus)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckSourceFreshness(pack, badPath, settings, time.Now()); err == nil {
		t.Fatal("expected error on malformed watch latest.json")
	}
}
