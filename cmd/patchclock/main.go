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
	"strconv"
	"syscall"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/deadline"
	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kev"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
	"github.com/rahulsharma-rks/patchclock/internal/notify"
	"github.com/rahulsharma-rks/patchclock/internal/waiver"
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
	// Inside a pod the default is the pod's own cluster, not a kubeconfig.
	defaultContext := "kind-patchclock"
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		defaultContext = ""
	}
	kubeContext := env("KUBE_CONTEXT", defaultContext)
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
	source := kev.New(dtrack.New(dtURL, apiKey), kev.CatalogURL)

	waiverFile := env("WAIVERS_FILE", "waivers.yaml")

	fixDays, err := strconv.Atoi(env("FIX_DAYS", "30"))
	if err != nil {
		return errors.New("FIX_DAYS must be a whole number of days")
	}
	deadlines, err := deadline.New(env("DEADLINE_STATE_FILE", ".patchclock-deadlines.json"), fixDays)
	if err != nil {
		return err
	}

	// Alerts are off unless a webhook is set.
	var notifier *notify.Notifier
	if webhook := os.Getenv("SLACK_WEBHOOK_URL"); webhook != "" {
		notifier, err = notify.New(webhook, env("ALERT_STATE_FILE", ".patchclock-alerts.json"))
		if err != nil {
			return err
		}
	} else {
		slog.Warn("SLACK_WEBHOOK_URL is not set, alerts are off")
	}

	var server *web.Server
	server, err = web.New(func(ctx context.Context) ([]inventory.Row, error) {
		images, err := kube.RunningImages(ctx, clientset)
		if err != nil {
			return nil, err
		}
		// Read on every sync, so a git pull takes effect without a restart.
		// A bad file waives nothing.
		waivers, err := waiver.Load(waiverFile, time.Now())
		if err != nil {
			slog.Error("waivers ignored", "error", err)
		}
		rows, err := inventory.Build(ctx, source, images, waivers)
		if err != nil {
			return nil, err
		}
		// The results are still right if the state cannot be saved.
		if err := deadlines.Apply(rows, time.Now()); err != nil {
			slog.Error("deadlines not saved", "error", err)
		}
		if notifier == nil {
			return rows, nil
		}
		// A Slack outage must not hide the results. Unsent alerts are
		// retried on the next sync.
		if err := notifier.Notify(ctx, rows); err != nil {
			slog.Error("alert failed", "error", err)
			server.AlertFailed()
		}
		return rows, nil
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
