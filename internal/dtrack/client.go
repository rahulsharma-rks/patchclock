// Package dtrack is a small client for the Dependency-Track REST API.
package dtrack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound means Dependency-Track has no project for the image.
var ErrNotFound = errors.New("not found")

const pageSize = 100

// Project is the part of a Dependency-Track project we use.
type Project struct {
	UUID          string `json:"uuid"`
	LastBomImport int64  `json:"lastBomImport"` // milliseconds; 0 if never
}

// Finding is one vulnerability in one component.
type Finding struct {
	Component struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"component"`
	Vulnerability struct {
		ID       string `json:"vulnId"`
		Severity string `json:"severity"`
		IsKEV    bool   `json:"isKev"`
		KEVDue   string `json:"-"` // CISA's fix-by date, set by package kev
	} `json:"vulnerability"`
}

// Client calls one Dependency-Track API server.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// New returns a client. baseURL is the API server, not the web UI.
func New(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

// Lookup finds a project by name and version.
func (c *Client) Lookup(ctx context.Context, name, version string) (Project, error) {
	query := url.Values{"name": {name}, "version": {version}}
	var p Project
	err := c.get(ctx, "/api/v1/project/lookup?"+query.Encode(), &p)
	return p, err
}

// Findings returns every finding of a project, following pagination.
func (c *Client) Findings(ctx context.Context, projectUUID string) ([]Finding, error) {
	var all []Finding
	for page := 1; ; page++ {
		path := fmt.Sprintf("/api/v1/finding/project/%s?pageNumber=%d&pageSize=%d",
			url.PathEscape(projectUUID), page, pageSize)
		var batch []Finding
		if err := c.get(ctx, path, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < pageSize {
			return all, nil
		}
	}
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")

	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("call dependency-track: %w", err)
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(res.Body).Decode(out)
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return fmt.Errorf("dependency-track returned %s for %s", res.Status, req.URL.Path)
	}
}
