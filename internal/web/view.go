package web

import (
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
