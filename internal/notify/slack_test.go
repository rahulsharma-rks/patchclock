package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
	"github.com/rahulsharma-rks/patchclock/internal/waiver"
)

func rows(cves ...string) []inventory.Row {
	return []inventory.Row{{
		Image: kube.Image{Namespace: "demo", Workload: "deployment/web", Owner: "<!channel>"},
		CVEs:  cves,
	}}
}

func TestAlertsOnceAndRetries(t *testing.T) {
	var messages []string
	status := http.StatusInternalServerError
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		messages = append(messages, string(body))
		w.WriteHeader(status)
	}))
	defer srv.Close()
	state := filepath.Join(t.TempDir(), "state.json")
	ctx := context.Background()

	n, err := New(srv.URL, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(ctx, rows("CVE-1")); err == nil {
		t.Fatal("want an error when Slack fails")
	}

	status = http.StatusOK
	if err := n.Notify(ctx, rows("CVE-1")); err != nil {
		t.Fatal(err)
	}
	// A restart must not repeat it.
	n, err = New(srv.URL, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(ctx, rows("CVE-1")); err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(ctx, rows("CVE-1", "CVE-2")); err != nil {
		t.Fatal(err)
	}

	if len(messages) != 3 { // failed, retried, then only the new CVE
		t.Fatalf("sent %d messages: %q", len(messages), messages)
	}
	if !strings.Contains(messages[2], "CVE-2") || strings.Contains(messages[2], "CVE-1") {
		t.Errorf("want only the new CVE: %s", messages[2])
	}
	if strings.Contains(messages[2], "<!channel>") || strings.Contains(messages[2], `\u003c!channel`) {
		t.Errorf("owner was not escaped: %s", messages[2])
	}
}

func TestErrorDoesNotLeakWebhook(t *testing.T) {
	n, err := New("http://127.0.0.1:1/secret-token", filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = n.Notify(context.Background(), rows("CVE-1"))
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("got %v", err)
	}
}

func TestAlertsAgainWhenWaiverEnds(t *testing.T) {
	var sent int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }))
	defer srv.Close()
	n, err := New(srv.URL, filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	waived := rows()
	waived[0].Waived = []waiver.Waiver{{CVE: "CVE-1"}}

	for _, state := range [][]inventory.Row{rows("CVE-1"), waived, rows("CVE-1")} {
		if err := n.Notify(context.Background(), state); err != nil {
			t.Fatal(err)
		}
	}
	if sent != 2 {
		t.Errorf("sent %d messages, want 2", sent)
	}
}

func TestAlertsAgainWhenExploited(t *testing.T) {
	var messages []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		messages = append(messages, string(body))
	}))
	defer srv.Close()
	n, err := New(srv.URL, filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	exploited := rows("CVE-1")
	exploited[0].KEV, exploited[0].KEVIDs = 1, []string{"CVE-1"}

	// Reported as critical, then added to the KEV list, then unchanged.
	for _, state := range [][]inventory.Row{rows("CVE-1"), exploited, exploited} {
		if err := n.Notify(context.Background(), state); err != nil {
			t.Fatal(err)
		}
	}
	if len(messages) != 2 {
		t.Fatalf("sent %d messages: %q", len(messages), messages)
	}
	if !strings.Contains(messages[1], "KNOWN-EXPLOITED: CVE-1") {
		t.Errorf("want the escalation named: %s", messages[1])
	}
}

func TestAlertsOnceWhenOverdue(t *testing.T) {
	var messages []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		messages = append(messages, string(body))
	}))
	defer srv.Close()
	n, err := New(srv.URL, filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	due := func(days int) []inventory.Row {
		r := rows("CVE-1")
		r[0].Deadlines = []inventory.Deadline{{CVE: "CVE-1", Due: "2027-01-31", Days: days}}
		return r
	}

	for _, state := range [][]inventory.Row{due(30), due(1), due(-1), due(-2)} {
		if err := n.Notify(context.Background(), state); err != nil {
			t.Fatal(err)
		}
	}
	if len(messages) != 2 {
		t.Fatalf("sent %d messages: %q", len(messages), messages)
	}
	if !strings.Contains(messages[0], "30 days left") || !strings.Contains(messages[1], "1 OVERDUE: CVE-1") {
		t.Errorf("messages: %q", messages)
	}
}
