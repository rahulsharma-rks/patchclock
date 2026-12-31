package web

import (
	"net/url"
	"strings"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

// Totals are the numbers at the top of the page.
type Totals struct {
	All, Exposed, KEV, Overdue, Unknown int
}

// Totals counts running containers for the summary cards.
func (s Snapshot) Totals() Totals {
	t := Totals{All: len(s.Rows)}
	for _, r := range s.Rows {
		switch r.Status {
		case inventory.Exposed:
			t.Exposed++
		case inventory.Unknown:
			t.Unknown++
		}
		if r.KEV > 0 {
			t.KEV++
		}
		if r.Overdue() > 0 {
			t.Overdue++
		}
	}
	return t
}

// imageName is the last part of an image reference, such as nginx:1.25.3,
// with a digest shortened.
func imageName(ref string) string {
	name := ref[strings.LastIndex(ref, "/")+1:]
	if i := strings.Index(name, "@sha256:"); i >= 0 && len(name) > i+20 {
		name = name[:i+20]
	}
	return name
}

// imageRegistry is everything before the name.
func imageRegistry(ref string) string {
	return ref[:strings.LastIndex(ref, "/")+1]
}

// statusClass is the CSS class for a status.
func statusClass(status inventory.Status) string {
	switch status {
	case inventory.Exposed:
		return "exposed"
	case inventory.Unknown:
		return "unknown"
	case inventory.Waived:
		return "waived"
	default:
		return "clear"
	}
}

// Urgent is the finding to fix first.
type Urgent struct {
	Row      inventory.Row
	Deadline inventory.Deadline
}

// First is the finding with the earliest deadline, which is the most overdue
// one if any are late. It is nil when no finding has a deadline.
func (s Snapshot) First() *Urgent {
	var first *Urgent
	// Rows arrive with known-exploited ones first, so those win a tie.
	for _, r := range s.Rows {
		if d := r.Next(); d != nil && (first == nil || d.Days < first.Deadline.Days) {
			first = &Urgent{Row: r, Deadline: *d}
		}
	}
	return first
}

// cveURL is the public page for a finding. NVD only knows CVE IDs; OSV has
// the others, such as ALPINE-CVE and GHSA.
func cveURL(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(id)
	}
	return "https://osv.dev/vulnerability/" + url.PathEscape(id)
}
