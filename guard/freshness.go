package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// RuntimeSettings holds resolved country and timezone preferences.
type RuntimeSettings struct {
	Country  string
	TimeZone string
	Location *time.Location
}

// FreshnessStatus reports whether a country rule pack trails tracked source updates.
type FreshnessStatus struct {
	Country          string `json:"country"`
	TimeZone         string `json:"time_zone"`
	EvaluatedDate    string `json:"evaluated_date"`
	RulesAsOf        string `json:"rules_as_of"`
	NewestSourceDate string `json:"newest_source_date,omitempty"`
	WatchAvailable   bool   `json:"watch_available"`
	Stale            bool   `json:"stale"`
	Warning          string `json:"warning,omitempty"`
}

type watchEntry struct {
	Country   string `json:"country"`
	URL       string `json:"url"`
	Hash      string `json:"hash"`
	CheckedOn string `json:"checked_on"`
	ChangedOn string `json:"changed_on"`
}

// ResolveSettings normalizes country and resolves the requested timezone or system local zone.
func ResolveSettings(country, timeZone string) (RuntimeSettings, error) {
	c := strings.TrimSpace(strings.ToLower(country))
	if c == "" {
		return RuntimeSettings{}, errors.New("country must be non-empty")
	}
	tz := strings.TrimSpace(timeZone)
	if tz == "" {
		tz = strings.TrimSpace(os.Getenv("TZ"))
	}
	if tz == "" {
		return RuntimeSettings{
			Country:  c,
			TimeZone: time.Local.String(),
			Location: time.Local,
		}, nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return RuntimeSettings{}, fmt.Errorf("invalid timezone %q: %w", tz, err)
	}
	return RuntimeSettings{
		Country:  c,
		TimeZone: loc.String(),
		Location: loc,
	}, nil
}

// CheckSourceFreshness compares pack.RulesAsOf against the newest tracked source change in watchLatestPath.
func CheckSourceFreshness(pack CountryPack, watchLatestPath string, settings RuntimeSettings, now time.Time) (FreshnessStatus, error) {
	loc := settings.Location
	if loc == nil {
		loc = time.Local
	}
	status := FreshnessStatus{
		Country:       settings.Country,
		TimeZone:      loc.String(),
		EvaluatedDate: now.In(loc).Format("2006-01-02"),
		RulesAsOf:     strings.TrimSpace(pack.RulesAsOf),
	}

	raw, err := os.ReadFile(watchLatestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return status, nil
		}
		return FreshnessStatus{}, fmt.Errorf("read watch latest %q: %w", watchLatestPath, err)
	}

	var entries map[string]watchEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return FreshnessStatus{}, fmt.Errorf("malformed watch latest %q: %w", watchLatestPath, err)
	}
	status.WatchAvailable = true

	packURLs := make(map[string]struct{}, len(pack.Rules))
	for _, r := range pack.Rules {
		if u := strings.TrimSpace(r.SourceURL); u != "" {
			packURLs[u] = struct{}{}
		}
	}

	newest := ""
	for _, entry := range entries {
		entryCountry := strings.TrimSpace(strings.ToLower(entry.Country))
		_, urlMatch := packURLs[strings.TrimSpace(entry.URL)]
		if entryCountry != "" && entryCountry != settings.Country {
			continue
		}
		if entryCountry == "" && !urlMatch {
			continue
		}
		candidate := strings.TrimSpace(entry.ChangedOn)
		if candidate == "" {
			candidate = strings.TrimSpace(entry.CheckedOn)
		}
		if len(candidate) == 10 && candidate > newest {
			newest = candidate
		}
	}

	status.NewestSourceDate = newest
	if status.RulesAsOf != "" && newest != "" && status.RulesAsOf < newest {
		status.Stale = true
		status.Warning = fmt.Sprintf(
			"warning: %s rules_as_of (%s) is older than newest watched source change (%s) [%s]",
			settings.Country,
			status.RulesAsOf,
			newest,
			status.TimeZone,
		)
	}
	return status, nil
}
