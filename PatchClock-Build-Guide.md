# PatchClock build guide: phase 1

**Goal:** one web page that lists the images running in a local Kubernetes cluster, with their critical and known-exploited CVEs from Dependency-Track.

**Done when:** a running workload shows real findings, an image with no SBOM shows `Unknown`, and stopping Dependency-Track produces a warning on the page instead of an empty, clean-looking list.

**What has been tested:** the Go code was formatted, vetted, unit tested and run against stand-in Kubernetes and Dependency-Track APIs, using client-go 0.29 on Linux. It has not been run against a real cluster or a real Dependency-Track, or with client-go 0.38 on macOS. Steps 3 to 6 and step 10 are where surprises are most likely. If one fails, stop there and keep the full error.

Run every command from the project folder unless the step says otherwise:

```bash
cd ~/Documents/Python/PatchClock
```

## Step 1: Install the tools

Check the memory on your Mac first. Docker needs about 6 GB for this.

```bash
echo "$(( $(sysctl -n hw.memsize) / 1024 / 1024 / 1024 )) GB"
```

Install with Homebrew. Skip anything you already have.

```bash
brew install go kubectl kind trivy gitleaks gh
brew install --cask docker-desktop
```

Open Docker Desktop, then go to **Settings > Resources** and give it at least 6 GB. On an 8 GB Mac, close other heavy apps while this runs.

Verify:

```bash
go version && docker info --format '{{.MemTotal}}' && kind version && trivy --version
```

## Step 2: Create the repository

Why first? So secrets are ignored before any secret exists.

```bash
git init -b main
mkdir -p cmd/patchclock internal/{kube,dtrack,inventory} \
  internal/web/{templates,static} scripts deploy/{dtrack,demo}
```

Create `.gitignore`:

```gitignore
.env
.DS_Store
/patchclock
```

Add a Git pre-commit hook that scans for secrets:

```bash
cat > .git/hooks/pre-commit <<'HOOK'
#!/bin/sh
exec gitleaks git --pre-commit --staged --redact
HOOK
chmod +x .git/hooks/pre-commit
```

## Step 3: Start Dependency-Track

```bash
curl -fL -o deploy/dtrack/docker-compose.yml https://dependencytrack.org/docker-compose.yml
```

Read the file before running it. It should define `apiserver`, `frontend` and `postgres`, with ports bound to localhost. The database password in it is a default: fine on your laptop, never anywhere else.

```bash
docker compose -f deploy/dtrack/docker-compose.yml up -d
docker compose -f deploy/dtrack/docker-compose.yml logs -f apiserver
```

Wait until the log settles, then press `Ctrl+C` (the containers keep running).

| What | Address |
|---|---|
| Web UI | http://localhost:8081 |
| API | http://localhost:8080 |

Sign in with `admin` / `admin` and set a new password.

## Step 4: Turn on vulnerability data

Why do we need this? Without it Dependency-Track has nothing to match against, and everything looks clean.

In the UI, open **Administration > Vulnerability Sources**:

1. **NVD:** enable it. It supplies severity ratings.
2. **OSV:** enable it and select the ecosystems `Debian`, `Alpine` and `Maven`. Debian and Alpine cover operating system packages; Maven is for the check in step 10.

Save both. The first download takes a while. Watch progress with:

```bash
docker compose -f deploy/dtrack/docker-compose.yml logs -f apiserver
```

## Step 5: Create an API key

Under **Administration > Access Management > Teams**:

1. Create a team called `patchclock`.
2. Give it these permissions: `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY`.
3. Generate an API key and copy it.

Create `.env` in VS Code (not with `echo`, which leaves the key in your shell history):

```bash
DT_API_KEY=paste-your-key-here
DT_URL=http://localhost:8080
KUBE_CONTEXT=kind-patchclock
```

Load it. Repeat this in every new terminal:

```bash
set -a; source .env; set +a
```

## Step 6: Create the cluster and demo workloads

```bash
kind create cluster --name patchclock
kubectl config current-context   # must print kind-patchclock
```

Create `deploy/demo/workloads.yaml`. The first image is deliberately old.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: demo
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: old-web
  namespace: demo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: old-web
  template:
    metadata:
      labels:
        app: old-web
    spec:
      containers:
        - name: nginx
          image: nginx:1.25.3
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: newer-web
  namespace: demo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: newer-web
  template:
    metadata:
      labels:
        app: newer-web
    spec:
      containers:
        - name: nginx
          image: nginx:alpine
```

```bash
kubectl apply -f deploy/demo/workloads.yaml
kubectl -n demo rollout status deployment/old-web
kubectl -n demo rollout status deployment/newer-web
```

Look at what we match on:

```bash
kubectl -n demo get pods -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}'
```

Each line should look like `docker.io/library/nginx@sha256:...`. Why the digest and not the tag? A tag can be moved to a different image; a digest cannot.

## Step 7: Write the code

Create each file in VS Code with exactly this content. The Go code is already `gofmt` formatted. Type `inventory.go` yourself if you can: it holds the decisions an interviewer will ask about.

### `internal/kube/kube.go`

```go
// Package kube reads the images that are running in a cluster.
package kube

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// Image is one container image running in one workload.
type Image struct {
	Namespace  string
	Workload   string
	Container  string
	Image      string // as written in the pod spec, e.g. nginx:1.21.0
	Repository string // e.g. docker.io/library/nginx
	Digest     string // e.g. sha256:abc...; empty if it cannot be determined
}

// NewClient connects using the named kubeconfig context. The context is
// explicit so the tool never reads a cluster you did not mean to point it at.
func NewClient(kubeContext string) (kubernetes.Interface, error) {
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig context %q: %w", kubeContext, err)
	}
	return kubernetes.NewForConfig(cfg)
}

// SplitImageID splits "repo@sha256:..." into repository and digest.
// Locally loaded images have no repository, so ok is false for them.
func SplitImageID(imageID string) (repository, digest string, ok bool) {
	imageID = strings.TrimPrefix(imageID, "docker-pullable://")
	repository, digest, ok = strings.Cut(imageID, "@")
	if !ok || repository == "" || !strings.HasPrefix(digest, "sha256:") {
		return "", "", false
	}
	return repository, digest, true
}

// RunningImages lists the images of every container in every running pod.
// Replicas of the same workload are reported once.
func RunningImages(ctx context.Context, client kubernetes.Interface) ([]Image, error) {
	pods, err := client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: "status.phase=Running",
	})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	seen := map[Image]bool{}
	var images []Image
	for _, pod := range pods.Items {
		for _, status := range pod.Status.ContainerStatuses {
			img := Image{
				Namespace: pod.Namespace,
				Workload:  workloadName(pod),
				Container: status.Name,
				Image:     status.Image,
			}
			if repo, digest, ok := SplitImageID(status.ImageID); ok {
				img.Repository, img.Digest = repo, digest
			}
			if !seen[img] {
				seen[img] = true
				images = append(images, img)
			}
		}
	}
	return images, nil
}

func workloadName(pod corev1.Pod) string {
	if len(pod.OwnerReferences) == 0 {
		return "pod/" + pod.Name
	}
	owner := pod.OwnerReferences[0]
	if owner.Kind == "ReplicaSet" {
		if hash := pod.Labels["pod-template-hash"]; hash != "" {
			return "deployment/" + strings.TrimSuffix(owner.Name, "-"+hash)
		}
	}
	return strings.ToLower(owner.Kind) + "/" + owner.Name
}
```

### `internal/kube/kube_test.go`

```go
package kube

import "testing"

func TestSplitImageID(t *testing.T) {
	tests := []struct {
		in, repo, digest string
		ok               bool
	}{
		{"docker.io/library/nginx@sha256:abc", "docker.io/library/nginx", "sha256:abc", true},
		{"docker-pullable://nginx@sha256:abc", "nginx", "sha256:abc", true},
		{"sha256:abc", "", "", false},
		{"", "", "", false},
	}
	for _, tt := range tests {
		repo, digest, ok := SplitImageID(tt.in)
		if repo != tt.repo || digest != tt.digest || ok != tt.ok {
			t.Errorf("SplitImageID(%q) = %q, %q, %v", tt.in, repo, digest, ok)
		}
	}
}
```

### `internal/dtrack/client.go`

```go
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
```

### `internal/inventory/inventory.go`

```go
// Package inventory joins running images with their findings.
package inventory

import (
	"context"
	"errors"
	"sort"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

// Status says how much we know about an image. "No data" is never "safe".
type Status string

const (
	Exposed    Status = "Exposed"           // critical or known-exploited findings
	NoCritical Status = "No critical found" // analysed, nothing critical or KEV
	Unknown    Status = "Unknown"           // no SBOM, or no digest to match on
)

// Row is one line of the dashboard.
type Row struct {
	kube.Image
	Status   Status
	Critical int
	KEV      int
	CVEs     []string // the critical or known-exploited IDs
}

// Source supplies project and finding data.
type Source interface {
	Lookup(ctx context.Context, name, version string) (dtrack.Project, error)
	Findings(ctx context.Context, projectUUID string) ([]dtrack.Finding, error)
}

// Build matches each image to its project by repository and digest.
// Any error other than "not found" is returned, so that an outage can
// never look like a clean result.
func Build(ctx context.Context, src Source, images []kube.Image) ([]Row, error) {
	rows := make([]Row, 0, len(images))
	for _, img := range images {
		row := Row{Image: img, Status: Unknown}
		if img.Digest == "" {
			rows = append(rows, row)
			continue
		}

		project, err := src.Lookup(ctx, img.Repository, img.Digest)
		if errors.Is(err, dtrack.ErrNotFound) || (err == nil && project.LastBomImport == 0) {
			rows = append(rows, row)
			continue
		}
		if err != nil {
			return nil, err
		}

		findings, err := src.Findings(ctx, project.UUID)
		if err != nil {
			return nil, err
		}
		summarise(&row, findings)
		rows = append(rows, row)
	}
	sortRows(rows)
	return rows, nil
}

func summarise(row *Row, findings []dtrack.Finding) {
	seen := map[string]bool{}
	for _, f := range findings {
		v := f.Vulnerability
		critical := v.Severity == "CRITICAL"
		if seen[v.ID] || (!critical && !v.IsKEV) {
			continue
		}
		seen[v.ID] = true
		if critical {
			row.Critical++
		}
		if v.IsKEV {
			row.KEV++
		}
		row.CVEs = append(row.CVEs, v.ID)
	}
	sort.Strings(row.CVEs)

	row.Status = NoCritical
	if len(row.CVEs) > 0 {
		row.Status = Exposed
	}
}

// sortRows puts the most urgent first: known-exploited, then critical,
// then unknown, then the rest.
func sortRows(rows []Row) {
	rank := map[Status]int{Exposed: 0, Unknown: 1, NoCritical: 2}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		return a.Namespace+a.Workload+a.Container < b.Namespace+b.Workload+b.Container
	})
}
```

### `internal/inventory/inventory_test.go`

```go
package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

type fakeSource struct {
	err      error
	findings []dtrack.Finding
}

func (f fakeSource) Lookup(_ context.Context, name, _ string) (dtrack.Project, error) {
	if name == "missing" {
		return dtrack.Project{}, dtrack.ErrNotFound
	}
	return dtrack.Project{UUID: "1", LastBomImport: 1}, f.err
}

func (f fakeSource) Findings(context.Context, string) ([]dtrack.Finding, error) {
	return f.findings, nil
}

func finding(id, severity string, kev bool) dtrack.Finding {
	var f dtrack.Finding
	f.Vulnerability.ID = id
	f.Vulnerability.Severity = severity
	f.Vulnerability.IsKEV = kev
	return f
}

func TestBuild(t *testing.T) {
	src := fakeSource{findings: []dtrack.Finding{
		finding("CVE-1", "CRITICAL", false),
		finding("CVE-1", "CRITICAL", false), // same CVE, second component
		finding("CVE-2", "HIGH", true),
		finding("CVE-3", "LOW", false),
	}}
	images := []kube.Image{
		{Workload: "no-sbom", Repository: "missing", Digest: "sha256:a"},
		{Workload: "no-digest"},
		{Workload: "bad", Repository: "nginx", Digest: "sha256:b"},
	}

	rows, err := Build(context.Background(), src, images)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Status != Exposed || rows[0].Critical != 1 || rows[0].KEV != 1 {
		t.Errorf("unexpected first row: %+v", rows[0])
	}
	for _, row := range rows[1:] {
		if row.Status != Unknown {
			t.Errorf("%s: status = %s, want Unknown", row.Workload, row.Status)
		}
	}
}

func TestBuildFailsWhenSourceIsDown(t *testing.T) {
	src := fakeSource{err: errors.New("connection refused")}
	images := []kube.Image{{Repository: "nginx", Digest: "sha256:b"}}

	if _, err := Build(context.Background(), src, images); err == nil {
		t.Fatal("want an error, got a result that could look clean")
	}
}
```

### `internal/web/server.go`

```go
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
}

// Server keeps the latest snapshot and serves it.
type Server struct {
	collect Collector
	tmpl    *template.Template

	mu       sync.RWMutex
	snapshot Snapshot
}

// New parses the templates and returns a server.
func New(collect Collector) (*Server, error) {
	tmpl, err := template.ParseFS(files, "templates/*.html")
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
		return
	}
	s.snapshot = Snapshot{Rows: rows, LastSync: time.Now()}
}

// Run syncs immediately and then on every tick until ctx is cancelled.
func (s *Server) Run(ctx context.Context, every time.Duration) {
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
	return mux
}

func (s *Server) render(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		snapshot := s.snapshot
		s.mu.RUnlock()

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.tmpl.ExecuteTemplate(w, name, snapshot); err != nil {
			slog.Error("render failed", "error", err)
		}
	}
}
```

### `internal/web/server_test.go`

```go
package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

func TestPageKeepsRowsAndWarnsWhenSyncFails(t *testing.T) {
	var fail bool
	server, err := New(func(context.Context) ([]inventory.Row, error) {
		if fail {
			return nil, errors.New("dependency-track is down")
		}
		return []inventory.Row{{
			Image:  kube.Image{Workload: "deployment/shop"},
			Status: inventory.Unknown,
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	server.Sync(context.Background())
	fail = true
	server.Sync(context.Background())

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	for _, want := range []string{"deployment/shop", "dependency-track is down"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page does not contain %q", want)
		}
	}
}
```

### `internal/web/templates/index.html`

```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PatchClock</title>
  <link rel="stylesheet" href="/static/style.css">
  <script src="/static/htmx.min.js" defer></script>
</head>
<body>
  <h1>PatchClock</h1>
  <p>Running images with critical or known-exploited vulnerabilities.</p>
  {{template "table" .}}
</body>
</html>
```

### `internal/web/templates/table.html`

```html
{{define "table"}}
<div id="inventory" hx-get="/rows" hx-trigger="every 30s" hx-swap="outerHTML">
  {{if .Error}}
    <p class="error">Sync failed, data may be out of date: {{.Error}}</p>
  {{end}}

  {{if .LastSync.IsZero}}
    <p>No successful sync yet.</p>
  {{else}}
    <p class="muted">Last synced {{.LastSync.Format "02 Jan 2006 15:04:05 MST"}}</p>
    <table>
      <thead>
        <tr>
          <th>Status</th><th>Namespace</th><th>Workload</th><th>Image</th>
          <th>KEV</th><th>Critical</th><th>CVEs</th>
        </tr>
      </thead>
      <tbody>
        {{range .Rows}}
          <tr>
            <td class="{{if eq .Status "Exposed"}}exposed{{else if eq .Status "Unknown"}}unknown{{end}}">
              {{.Status}}
            </td>
            <td>{{.Namespace}}</td>
            <td>{{.Workload}} <span class="muted">({{.Container}})</span></td>
            <td>{{.Image.Image}}</td>
            {{if eq .Status "Unknown"}}
              <td>-</td><td>-</td><td>-</td>
            {{else}}
              <td>{{.KEV}}</td>
              <td>{{.Critical}}</td>
              <td>{{if .CVEs}}<details><summary>Show</summary>{{range .CVEs}}<div>{{.}}</div>{{end}}</details>{{end}}</td>
            {{end}}
          </tr>
        {{else}}
          <tr><td colspan="7">No running pods found.</td></tr>
        {{end}}
      </tbody>
    </table>
  {{end}}
</div>
{{end}}
```

### `internal/web/static/style.css`

```css
body {
  font-family: system-ui, sans-serif;
  margin: 2rem;
  color: #1c1c1c;
}

table {
  border-collapse: collapse;
  width: 100%;
}

th,
td {
  border-bottom: 1px solid #ddd;
  padding: 0.5rem 0.75rem;
  text-align: left;
  vertical-align: top;
}

.muted {
  color: #666;
}

.exposed {
  color: #a40000;
  font-weight: 600;
}

.unknown {
  color: #8a5a00;
  font-weight: 600;
}

.error {
  background: #fdecea;
  border: 1px solid #a40000;
  padding: 0.75rem;
}
```

### `cmd/patchclock/main.go`

```go
// Command patchclock shows which running images are exposed to risky CVEs.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
	"github.com/rahulsharma-rks/patchclock/internal/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("patchclock stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	apiKey := os.Getenv("DT_API_KEY")
	if apiKey == "" {
		return errors.New("DT_API_KEY is not set")
	}
	dtURL := env("DT_URL", "http://localhost:8080")
	kubeContext := env("KUBE_CONTEXT", "kind-patchclock")
	// Localhost only: there is no login yet.
	addr := env("LISTEN_ADDR", "127.0.0.1:8090")

	every, err := time.ParseDuration(env("SYNC_INTERVAL", "1m"))
	if err != nil || every <= 0 {
		return fmt.Errorf("SYNC_INTERVAL must be a positive duration such as 1m")
	}

	clientset, err := kube.NewClient(kubeContext)
	if err != nil {
		return err
	}
	source := dtrack.New(dtURL, apiKey)

	server, err := web.New(func(ctx context.Context) ([]inventory.Row, error) {
		images, err := kube.RunningImages(ctx, clientset)
		if err != nil {
			return nil, err
		}
		return inventory.Build(ctx, source, images)
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go server.Run(ctx, every)

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	slog.Info("listening", "url", "http://"+addr, "kubeContext", kubeContext)
	if err := httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
```

### `scripts/upload-sboms.sh`

```bash
#!/usr/bin/env bash
# Generate an SBOM for every image running in the cluster and upload it to
# Dependency-Track. Project name = repository, project version = digest.
set -euo pipefail

: "${DT_API_KEY:?DT_API_KEY is not set}"
DT_URL="${DT_URL:-http://localhost:8080}"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-patchclock}"

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

arch="$(kubectl --context "$KUBE_CONTEXT" get nodes \
  -o jsonpath='{.items[0].status.nodeInfo.architecture}')"

kubectl --context "$KUBE_CONTEXT" get pods --all-namespaces \
  --field-selector=status.phase=Running \
  -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' |
  sort -u >"$workdir/images.txt"

failed=0
while IFS= read -r image; do
  if [[ "$image" != *@sha256:* ]]; then
    echo "SKIP (no registry digest): $image"
    continue
  fi

  echo "Scanning $image"
  if ! trivy image --quiet --image-src remote --platform "linux/$arch" \
    --format cyclonedx --output "$workdir/sbom.json" "$image" </dev/null; then
    echo "FAILED to create SBOM: $image" >&2
    failed=1
    continue
  fi

  if ! curl --fail-with-body --silent --show-error \
    --request POST "$DT_URL/api/v1/bom" \
    --header "X-Api-Key: $DT_API_KEY" \
    --form-string "autoCreate=true" \
    --form-string "projectName=${image%@*}" \
    --form-string "projectVersion=${image#*@}" \
    --form "bom=@$workdir/sbom.json" </dev/null; then
    echo "FAILED to upload: $image" >&2
    failed=1
  fi
  echo
done <"$workdir/images.txt"

exit "$failed"
```

```bash
chmod +x scripts/upload-sboms.sh
```

Download htmx into the project, so the page loads nothing from a CDN at runtime, and check the file:

```bash
curl -fL -o internal/web/static/htmx.min.js \
  https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/dist/htmx.min.js

echo "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717  internal/web/static/htmx.min.js" | shasum -a 256 -c
```

It must print `OK`.

## Step 8: Build and test

```bash
go mod init github.com/rahulsharma-rks/patchclock
go get k8s.io/client-go@v0.38.0 k8s.io/api@v0.38.0 k8s.io/apimachinery@v0.38.0
go mod tidy
gofmt -l .        # should print nothing
go vet ./...
go test ./...
go build ./cmd/patchclock
```

## Step 9: Run it, then upload SBOMs

Terminal 1:

```bash
set -a; source .env; set +a
go run ./cmd/patchclock
```

Open http://127.0.0.1:8090. Both demo images should show **Unknown**. That is correct: no SBOM exists yet.

Terminal 2:

```bash
cd ~/Documents/Python/PatchClock
set -a; source .env; set +a
./scripts/upload-sboms.sh
```

The cluster's own system images get scanned too, so this takes a few minutes. Each upload prints a token. After a minute or two, the page refreshes with results.

If findings are missing because step 4 was still downloading, run the script again once it finishes.

## Step 10: Prove that known-exploited CVEs show up

The nginx images may have no known-exploited CVE, so test that path with a tiny SBOM containing the Log4Shell library. No vulnerable software runs; this is only a text file.

Create `deploy/demo/log4shell-sbom.json`:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "library",
      "group": "org.apache.logging.log4j",
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    }
  ]
}
```

```bash
curl --fail-with-body -X POST "$DT_URL/api/v1/bom" \
  -H "X-Api-Key: $DT_API_KEY" \
  --form-string autoCreate=true \
  --form-string projectName=pipeline-check \
  --form-string projectVersion=1 \
  -F bom=@deploy/demo/log4shell-sbom.json
```

In the Dependency-Track UI, open the `pipeline-check` project. You should see `CVE-2021-44228` (or its GitHub advisory alias) marked critical and known exploited. It will not appear in PatchClock, because nothing in the cluster runs it. That is the point of matching against running images.

## Step 11: Check the failure behaviour

```bash
docker compose -f deploy/dtrack/docker-compose.yml stop apiserver
```

Within a minute or so the page should show **Sync failed, data may be out of date**, keeping the last results and their timestamp. Then:

```bash
docker compose -f deploy/dtrack/docker-compose.yml start apiserver
```

The warning should clear after the next successful sync. Take a screenshot of both states for the README.

## Step 12: Commit and push

Create `README.md` with your project description and this line at the top: `Work in progress.`

```bash
git add .
git status            # .env must NOT be listed
git commit -m "Show running images with critical and known-exploited CVEs"
```

Create the GitHub repository. Start private, and make it public when you are happy with it.

```bash
gh auth login
gh repo create patchclock --private --source=. --push
```

## Clean up

```bash
kind delete cluster --name patchclock
docker compose -f deploy/dtrack/docker-compose.yml stop
```

`stop` keeps your data. `down -v` would delete it, including the downloaded vulnerability data.

## If something goes wrong

| Symptom | Likely cause | Check |
|---|---|---|
| `401` from the API | Key not loaded | `echo ${#DT_API_KEY}` should not be `0` |
| `403` from the API | Missing permission | Step 5 |
| Everything says `Unknown` | SBOMs not uploaded, or digest mismatch | Compare project versions in the UI with step 6 output |
| No critical findings at all | Vulnerability data still downloading | API server logs, then rerun the upload script |
| `connection refused` to the cluster | Docker or kind not running | `kind get clusters` |
| API server container restarts | Not enough memory | Docker Desktop resources |

## Known limits of phase 1

- No login, so it listens on `127.0.0.1` only. Keep it that way.
- SBOMs are uploaded by a script. Later they come from the registry.
- `Unknown` includes images loaded with `kind load`, which have no registry digest.
- A newly uploaded SBOM can briefly show `No critical found` while analysis is still running.
- Severity is whatever Dependency-Track reports; unrated CVEs are not counted as critical.

## What comes after

Each phase gets exact commands and code when we reach it, after the previous one passes. Writing them now would mean guessing at things phase 1 is meant to find out.

| Phase | Work | Done when |
|---|---|---|
| 2 | GitHub Actions: tests, Gitleaks, gosec, govulncheck, Hadolint, Trivy, Dockerfile | A bad pull request is blocked |
| 3 | Owners, PostgreSQL, Slack alerts, login | The right team is alerted once |
| 4 | Waivers by pull request, Argo CD, Kyverno in warn mode | A waiver applies and expires |
| 5 | Cosign signing, SBOM attestations in the registry | The upload script is no longer needed |
| 6 | Prometheus, Grafana | A stalled sync raises an alert |
| 7 | Helm chart, Terraform, EKS | It installs on AWS from the chart |
| 8 | Failure drills, ZAP, threat model, README | Each failure has a short write-up |
