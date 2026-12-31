package deadline

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

func day(s string) time.Time {
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		panic(err)
	}
	return t.Add(15 * time.Hour)
}

func rows(cves ...string) []inventory.Row {
	return []inventory.Row{{
		Image: kube.Image{Namespace: "demo", Workload: "deployment/web", Container: "app"},
		CVEs:  cves,
	}}
}

func apply(t *testing.T, tr *Tracker, r []inventory.Row, date string) []inventory.Deadline {
	t.Helper()
	if err := tr.Apply(r, day(date)); err != nil {
		t.Fatal(err)
	}
	if len(r) == 0 {
		return nil
	}
	return r[0].Deadlines
}

func TestClockStartsAtFirstSightAndSurvivesGapsAndRestarts(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s.json")
	tr, err := New(state, 30)
	if err != nil {
		t.Fatal(err)
	}
	got := apply(t, tr, rows("CVE-1"), "2027-01-01")
	if got[0].Due != "2027-01-31" || got[0].Days != 30 {
		t.Fatalf("first sight: %+v", got[0])
	}

	apply(t, tr, nil, "2027-01-10") // workload missing for a while
	tr, err = New(state, 30)
	if err != nil {
		t.Fatal(err)
	}
	got = apply(t, tr, rows("CVE-1"), "2027-01-31")
	if got[0].Days != 0 || got[0].Overdue() {
		t.Fatalf("on the due day: %+v", got[0])
	}
	got = apply(t, tr, rows("CVE-1"), "2027-02-02")
	if !got[0].Overdue() || got[0].Late() != 2 {
		t.Fatalf("after the due day: %+v", got[0])
	}

	// Gone for more than keepDays: the clock starts again.
	apply(t, tr, nil, "2027-03-10")
	got = apply(t, tr, rows("CVE-1"), "2027-03-11")
	if got[0].Days != 30 {
		t.Fatalf("after being forgotten: %+v", got[0])
	}
}

func TestEarlierKEVDateWins(t *testing.T) {
	tr, err := New(filepath.Join(t.TempDir(), "s.json"), 30)
	if err != nil {
		t.Fatal(err)
	}
	r := rows("CVE-1", "CVE-2", "CVE-3")
	r[0].KEVDue = map[string]string{"CVE-2": "2027-01-05", "CVE-3": "2027-06-01"}
	got := apply(t, tr, r, "2027-01-01")

	want := map[string]string{"CVE-1": "2027-01-31", "CVE-2": "2027-01-05", "CVE-3": "2027-01-31"}
	for _, d := range got {
		if d.Due != want[d.CVE] {
			t.Errorf("%s due %s, want %s", d.CVE, d.Due, want[d.CVE])
		}
	}
	if got[0].CVE != "CVE-2" {
		t.Errorf("most urgent should be first: %+v", got)
	}
}
