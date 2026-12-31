// Package web serves the dashboard.
package web

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

//go:embed templates/*.html static
var files embed.FS

// Collector returns the current state of the cluster.
type Collector func(ctx context.Context) ([]inventory.Row, error)

// Snapshot is what the page shows.
type Snapshot struct {
	Rows     []inventory.Row
	LastSync time.Time // last successful sync
	Error    string    // set when the most recent sync failed
	Stale    bool      // the last success is older than it should be
}

// Server keeps the latest snapshot and serves it.
type Server struct {
	collect Collector
	tmpl    *template.Template

	mu       sync.RWMutex
	snapshot Snapshot
	maxAge   time.Duration // zero until Run sets it

	syncFailures  uint64 // guarded by mu
	alertFailures atomic.Uint64
}

// New parses the templates and returns a server.
func New(collect Collector) (*Server, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"imageName":     imageName,
		"imageRegistry": imageRegistry,
		"statusClass":   statusClass,
		"cveURL":        cveURL,
	}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{collect: collect, tmpl: tmpl}, nil
}

// Sync refreshes the snapshot. On failure it keeps the old rows and
// records the error, so the page can say the data is stale.
func (s *Server) Sync(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	rows, err := s.collect(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		slog.Error("sync failed", "error", err)
		s.snapshot.Error = err.Error()
		s.syncFailures++
		return
	}
	s.snapshot = Snapshot{Rows: rows, LastSync: time.Now()}
}

// Run syncs immediately and then on every tick until ctx is cancelled.
func (s *Server) Run(ctx context.Context, every time.Duration) {
	s.mu.Lock()
	// Three missed syncs, plus the longest a single sync may take.
	s.maxAge = 3*every + 2*time.Minute
	s.mu.Unlock()

	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", s.render("index.html"))
	mux.HandleFunc("GET /rows", s.render("table"))
	mux.HandleFunc("GET /metrics", s.metrics)
	return mux
}

func (s *Server) render(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		snapshot := s.snapshot
		maxAge := s.maxAge
		s.mu.RUnlock()
		snapshot.Stale = maxAge > 0 && !snapshot.LastSync.IsZero() && time.Since(snapshot.LastSync) > maxAge

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.tmpl.ExecuteTemplate(w, name, snapshot); err != nil {
			slog.Error("render failed", "error", err)
		}
	}
}
