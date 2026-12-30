package waiver

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

// This is the merge gate: a pull request with a bad waivers.yaml fails here.
func TestRepositoryWaivers(t *testing.T) {
	path := "../../waivers.yaml"
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func load(t *testing.T, content string) (List, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "waivers.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path, now)
}

func entry(reason, expires string) string {
	return "waivers:\n- cve: CVE-1\n  namespace: demo\n  workload: deployment/web\n" +
		"  reason: \"" + reason + "\"\n  expires: \"" + expires + "\"\n"
}

func TestLoadRejectsBadEntries(t *testing.T) {
	for name, content := range map[string]string{
		"no reason":     entry(" ", "2027-01-20"),
		"bad date":      entry("no fix", "20 Jan"),
		"too far ahead": entry("no fix", "2027-06-01"),
		"unknown field": entry("no fix", "2027-01-20") + "  forever: true\n",
	} {
		if _, err := load(t, content); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestFind(t *testing.T) {
	list, err := load(t, entry("no fix", "2027-01-10"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := list.Find("demo", "deployment/web", "CVE-1", now); !ok {
		t.Error("want a match on the last day")
	}
	if _, ok := list.Find("demo", "deployment/web", "CVE-1", now.AddDate(0, 0, 1)); ok {
		t.Error("want it expired the next day")
	}
	if _, ok := list.Find("demo", "deployment/other", "CVE-1", now); ok {
		t.Error("want no match on another workload")
	}
}
