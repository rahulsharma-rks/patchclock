package web

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

// AlertFailed counts an alert that could not be delivered.
func (s *Server) AlertFailed() { s.alertFailures.Add(1) }

// label escapes a value for the Prometheus text format.
var label = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace

// metrics writes the Prometheus text format. A handful of gauges and
// counters does not justify another dependency.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	snapshot, syncFailures := s.snapshot, s.syncFailures
	s.mu.RUnlock()

	var b bytes.Buffer
	header := func(name, kind, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}

	lastSync := int64(0) // never
	if !snapshot.LastSync.IsZero() {
		lastSync = snapshot.LastSync.Unix()
	}
	header("patchclock_last_successful_sync_timestamp_seconds", "gauge", "When the last successful sync finished, 0 if never.")
	fmt.Fprintf(&b, "patchclock_last_successful_sync_timestamp_seconds %d\n", lastSync)
	header("patchclock_sync_failures_total", "counter", "Syncs that failed.")
	fmt.Fprintf(&b, "patchclock_sync_failures_total %d\n", syncFailures)
	header("patchclock_alert_failures_total", "counter", "Alerts that could not be delivered.")
	fmt.Fprintf(&b, "patchclock_alert_failures_total %d\n", s.alertFailures.Load())

	// Before the first sync there is nothing to report. Publishing zeros
	// would read as "no exposure".
	if !snapshot.LastSync.IsZero() {
		count := map[inventory.Status]int{}
		for _, row := range snapshot.Rows {
			count[row.Status]++
		}
		header("patchclock_workloads", "gauge", "Running containers by status.")
		for _, status := range []inventory.Status{inventory.Exposed, inventory.Unknown, inventory.Waived, inventory.NoCritical} {
			fmt.Fprintf(&b, "patchclock_workloads{status=\"%s\"} %d\n", label(string(status)), count[status])
		}

		perWorkload := []struct {
			name, help string
			value      func(inventory.Row) int
		}{
			{"patchclock_workload_critical", "Critical CVEs not waived.", func(r inventory.Row) int { return r.Critical }},
			{"patchclock_workload_kev", "Known-exploited CVEs.", func(r inventory.Row) int { return r.KEV }},
			{"patchclock_workload_overdue", "CVEs past their fix-by date.", func(r inventory.Row) int { return r.Overdue() }},
			{"patchclock_workload_waived", "CVEs hidden by a waiver.", func(r inventory.Row) int { return len(r.Waived) }},
		}
		for _, m := range perWorkload {
			header(m.name, "gauge", m.help)
			for _, r := range snapshot.Rows {
				// No data is not zero.
				if r.Status == inventory.Unknown {
					continue
				}
				fmt.Fprintf(&b, "%s{namespace=\"%s\",workload=\"%s\",container=\"%s\",owner=\"%s\"} %d\n",
					m.name, label(r.Namespace), label(r.Workload), label(r.Container), label(r.Owner), m.value(r))
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if _, err := w.Write(b.Bytes()); err != nil {
		slog.Error("metrics failed", "error", err)
	}
}
