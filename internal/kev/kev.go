// Package kev marks findings that are in CISA's Known Exploited
// Vulnerabilities catalogue. Dependency-Track cannot do this for Debian
// and Alpine advisories, which it does not link to their CVE IDs.
package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

// CatalogURL is where CISA publishes the catalogue.
const CatalogURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

const maxAge = 12 * time.Hour

// Source wraps another source and sets IsKEV from the catalogue.
type Source struct {
	inventory.Source
	url  string
	http *http.Client

	mu     sync.Mutex
	ids    map[string]string // CVE ID -> CISA's due date
	loaded time.Time
}

// New returns a source that checks next's findings against url.
func New(next inventory.Source, url string) *Source {
	return &Source{
		Source: next,
		url:    url,
		http:   &http.Client{Timeout: 30 * time.Second},
	}
}

// Findings returns next's findings with known-exploited ones marked.
func (s *Source) Findings(ctx context.Context, projectUUID string) ([]dtrack.Finding, error) {
	findings, err := s.Source.Findings(ctx, projectUUID)
	if err != nil {
		return nil, err
	}
	ids, err := s.catalog(ctx)
	if err != nil {
		return nil, err
	}
	for i := range findings {
		v := &findings[i].Vulnerability
		if due, ok := ids[cveID(v.ID)]; ok {
			v.IsKEV, v.KEVDue = true, due
		}
	}
	return findings, nil
}

// cveID turns DEBIAN-CVE-2024-1 and ALPINE-CVE-2024-1 into CVE-2024-1.
func cveID(id string) string {
	return strings.TrimPrefix(strings.TrimPrefix(id, "DEBIAN-"), "ALPINE-")
}

// catalog returns the cached catalogue, refreshing it when it is old. An
// old copy is better than none. With no copy at all it returns an error,
// so that "not checked" is never shown as "not exploited".
func (s *Source) catalog(ctx context.Context) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.ids != nil && time.Since(s.loaded) < maxAge {
		return s.ids, nil
	}
	ids, err := s.fetch(ctx)
	if err != nil {
		if s.ids != nil {
			slog.Warn("using old KEV catalogue", "loaded", s.loaded, "error", err)
			return s.ids, nil
		}
		return nil, fmt.Errorf("load KEV catalogue: %w", err)
	}
	s.ids, s.loaded = ids, time.Now()
	slog.Info("loaded KEV catalogue", "entries", len(ids))
	return ids, nil
}

func (s *Source) fetch(ctx context.Context) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("got %s", res.Status)
	}

	var body struct {
		Vulnerabilities []struct {
			CVEID   string `json:"cveID"`
			DueDate string `json:"dueDate"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		return nil, err
	}
	if len(body.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("catalogue is empty")
	}
	ids := make(map[string]string, len(body.Vulnerabilities))
	for _, v := range body.Vulnerabilities {
		ids[v.CVEID] = v.DueDate
	}
	return ids, nil
}
