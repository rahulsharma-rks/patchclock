// Package notify tells each owning team, once, about new vulnerabilities in
// what they are running.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

// maxCVEs keeps a message readable; the dashboard has the full list.
const maxCVEs = 5

// Notifier posts to a Slack incoming webhook and remembers what it sent.
// It is not safe for concurrent use; the sync loop is its only caller.
type Notifier struct {
	webhook   string
	stateFile string
	http      *http.Client
	sent      map[string][]string // workload -> CVEs already reported
}

// New loads what was sent before. A missing state file means nothing was.
func New(webhook, stateFile string) (*Notifier, error) {
	n := &Notifier{
		webhook:   webhook,
		stateFile: filepath.Clean(stateFile),
		http:      &http.Client{Timeout: 10 * time.Second},
		sent:      map[string][]string{},
	}
	data, err := os.ReadFile(n.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read alert state: %w", err)
	}
	if err := json.Unmarshal(data, &n.sent); err != nil {
		return nil, fmt.Errorf("alert state %s is damaged: %w", n.stateFile, err)
	}
	return n, nil
}

type alert struct {
	key  string
	row  inventory.Row
	cves []string // not reported before
}

// Notify sends one message per owner for findings not reported before. An
// alert is only remembered after Slack accepted it.
func (n *Notifier) Notify(ctx context.Context, rows []inventory.Row) error {
	byOwner := map[string][]alert{}
	forgot := false
	for _, row := range rows {
		key := row.Namespace + "/" + row.Workload + "/" + row.Container
		// Forget waived CVEs, so they are reported again once the waiver ends.
		for _, w := range row.Waived {
			if i := slices.Index(n.sent[key], w.CVE); i >= 0 {
				n.sent[key] = slices.Delete(n.sent[key], i, i+1)
				forgot = true
			}
		}
		var fresh []string
		for _, cve := range row.CVEs {
			if !slices.Contains(n.sent[key], cve) {
				fresh = append(fresh, cve)
			}
		}
		if len(fresh) > 0 {
			byOwner[row.Owner] = append(byOwner[row.Owner], alert{key, row, fresh})
		}
	}

	if forgot {
		if err := n.save(); err != nil {
			return err
		}
	}

	owners := make([]string, 0, len(byOwner))
	for owner := range byOwner {
		owners = append(owners, owner)
	}
	sort.Strings(owners)

	for _, owner := range owners {
		alerts := byOwner[owner]
		if err := n.post(ctx, message(owner, alerts)); err != nil {
			return err
		}
		for _, a := range alerts {
			n.sent[a.key] = append(n.sent[a.key], a.cves...)
		}
		if err := n.save(); err != nil {
			return err
		}
	}
	return nil
}

// escape stops text from the cluster being read as Slack markup, such as
// <!channel>.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace

func message(owner string, alerts []alert) string {
	if owner == "" {
		owner = "nobody (please claim these)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PatchClock: new vulnerabilities for %s\n", escape(owner))
	for _, a := range alerts {
		shown := a.cves
		more := ""
		if len(shown) > maxCVEs {
			more = fmt.Sprintf(" and %d more", len(shown)-maxCVEs)
			shown = shown[:maxCVEs]
		}
		fmt.Fprintf(&b, "- %s/%s (%s): %d new, %d known-exploited. %s%s\n",
			escape(a.row.Namespace), escape(a.row.Workload), escape(a.row.Image.Image),
			len(a.cves), a.row.KEV, escape(strings.Join(shown, ", ")), more)
	}
	return b.String()
}

func (n *Notifier) post(ctx context.Context, text string) error {
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhook, bytes.NewReader(body))
	if err != nil {
		return errors.New("SLACK_WEBHOOK_URL is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/json")

	res, err := n.http.Do(req)
	if err != nil {
		// The webhook URL is a secret, and *url.Error would log it.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("post to slack: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("slack returned %s", res.Status)
	}
	return nil
}

// save replaces the state file in one step, so a crash cannot leave half.
func (n *Notifier) save() error {
	data, err := json.Marshal(n.sent)
	if err != nil {
		return err
	}
	tmp := n.stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("save alert state: %w", err)
	}
	if err := os.Rename(tmp, n.stateFile); err != nil {
		return fmt.Errorf("save alert state: %w", err)
	}
	return nil
}
