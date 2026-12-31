# PatchClock

PatchClock answers one question: **which of the images running in my cluster right now have critical or known-exploited vulnerabilities?**

A scan in CI tells you what was wrong on the day you built an image. New CVEs are published after it is deployed. PatchClock matches what is running against vulnerability data that keeps updating.

**Status:** work in progress. It runs locally against a [kind](https://kind.sigs.k8s.io/) cluster.

![PatchClock dashboard showing two exposed nginx workloads](docs/dashboard.png)

## How it works

```mermaid
flowchart LR
    K[Kubernetes API] -->|running image digests| P[PatchClock]
    S[upload-sboms.sh<br>Trivy] -->|SBOM per image| D[Dependency-Track]
    D -->|findings| P
    C[CISA KEV list] -->|known-exploited CVEs| P
    P --> U[Web dashboard]
    P -->|new CVEs per owner| SL[Slack]
```

Each running image is matched by repository and digest, not by tag, because a tag can be moved to a different image.

| Status | Meaning |
|---|---|
| Exposed | At least one critical or known-exploited finding |
| No critical found | Analysed, and neither was found |
| Unknown | No SBOM, or no digest to match on. It is never treated as safe |

## Owners and alerts

Set `patchclock.io/owner` on a namespace, or on a pod template to override it. PatchClock sends one Slack message per owner, listing only CVEs it has not sent before for that workload. If a reported CVE is later added to the KEV list, it is sent again, marked as known-exploited. Sidecars are included, and Jobs started by a CronJob are reported under the CronJob's name. Alerts are on when `SLACK_WEBHOOK_URL` is set.

## Deadlines

Every listed finding must be fixed within 30 days of PatchClock first seeing it (`FIX_DAYS`). A known-exploited one is due on [CISA's date](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) if that is earlier, which for an old CVE can already be in the past. The dashboard shows what is due next, Slack reports a finding once more when it becomes overdue, and Prometheus alerts on it. A waiver does not restart the clock. A finding is forgotten 30 days after it was last seen.

## Waivers

Add an entry to [`waivers.yaml`](waivers.yaml) in a pull request: CVE, namespace, workload, reason and expiry date. The `test` check rejects a missing reason, a misspelled field or a date more than 90 days ahead. When a waiver expires the finding returns and its owner is alerted again. Known-exploited findings cannot be waived.

## Verify the image

Each merge to `main` publishes `ghcr.io/rahulsharma-rks/patchclock`, signed with Cosign by the CI workflow, with its SBOM attached as a signed attestation. There is no signing key to store.

```bash
IMAGE=ghcr.io/rahulsharma-rks/patchclock:main
ID=https://github.com/rahulsharma-rks/patchclock/.github/workflows/ci.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com

cosign verify "$IMAGE" --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation "$IMAGE" --type cyclonedx --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
```

## Enforce signatures in the cluster

A signature only helps if something checks it. [`deploy/kyverno`](deploy/kyverno/verify-patchclock-image.yaml) makes [Kyverno](https://kyverno.io/) refuse any PatchClock image that this repository's CI did not sign on `main`.

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm install kyverno kyverno/kyverno -n kyverno --create-namespace --wait
kubectl apply -f deploy/kyverno/verify-patchclock-image.yaml
```

Tested with Kyverno 1.20.0 on kind. An unsigned image pushed under the same name is rejected:

```text
Error from server: admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-patchclock-image" denied the request:
Policy verify-patchclock-image failed: image is not signed by the PatchClock CI workflow on main
```

The policy covers PatchClock images in the `demo` and `patchclock` namespaces only. Other images are not checked.

## Run it in the cluster

The chart in [`deploy/chart/patchclock`](deploy/chart/patchclock) runs PatchClock with a read-only service account and a volume for its state.

```bash
kubectl create namespace patchclock
kubectl -n patchclock create secret generic patchclock \
  --from-literal=DT_API_KEY="$DT_API_KEY" \
  --from-literal=SLACK_WEBHOOK_URL="$SLACK_WEBHOOK_URL"
helm install patchclock deploy/chart/patchclock -n patchclock \
  --set image.digest=sha256:... \
  --set-file waivers=waivers.yaml
kubectl -n patchclock port-forward deployment/patchclock 8090:8090
```

A merged waiver takes effect after `git pull` and `helm upgrade` with the same `--set-file`. SBOM uploads still run from `scripts/upload-sboms.sh`.

## Run it on EKS

[`deploy/terraform`](deploy/terraform) creates a VPC and a small EKS cluster, and [`deploy/eks`](deploy/eks) runs Dependency-Track inside it. Add `--set sbomUpload.enabled=true` to the chart to scan and upload from the cluster. It is meant to be created, tried and destroyed: delete the `dtrack` and `patchclock` namespaces before `terraform destroy`, or their disks stay behind.

## Metrics

PatchClock serves Prometheus metrics at `/metrics`. To run Prometheus and Grafana next to it:

```bash
docker compose -f deploy/monitoring/docker-compose.yml up -d
```

Grafana is at http://localhost:3000 (`admin` / `admin`, then change it) with a PatchClock dashboard. Alert rules show at http://localhost:9090/alerts; no Alertmanager is set up, so they do not send notifications.

## Decisions worth explaining

- **A failed sync is shown, not hidden.** The page keeps the last results and says they may be out of date.
- **KEV is checked inside PatchClock.** Debian and Alpine advisories such as `DEBIAN-CVE-2024-4741` name their CVE as `upstream`, not as an alias, so Dependency-Track did not link them. PatchClock reads the CVE ID from the advisory name and checks it against CISA's list. If the list has never loaded, the sync fails instead of showing zero.
- **The CI gate blocks merges.** Tests, Gitleaks, gosec, govulncheck, Hadolint and Trivy are all required checks. On its first run, govulncheck found a reachable flaw in `golang.org/x/net` (GO-2026-7051), fixed by upgrading.

![Pull request blocked by a failing required check](docs/merge-blocked.png)

## Run it locally

You need Docker (at least 6 GB of memory), Go, kubectl, kind and Trivy.

1. Start Dependency-Track:

   ```bash
   docker compose -f deploy/dtrack/docker-compose.yml up -d
   ```

2. Open http://localhost:8081 and sign in (`admin` / `admin`, then change it).
3. Under **Administration**, enable the NVD and OSV vulnerability sources (OSV ecosystems: Debian, Alpine, Maven), run **Mirror now** and wait for it to finish.
4. Create a team with `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY`, and generate an API key.
5. Put these in a `.env` file, which Git ignores:

   ```bash
   DT_API_KEY=your-key
   DT_URL=http://localhost:8080
   KUBE_CONTEXT=kind-patchclock
   ```

6. Create the cluster and start the app:

   ```bash
   kind create cluster --name patchclock
   kubectl apply -f deploy/demo/workloads.yaml
   set -a; source .env; set +a
   go run ./cmd/patchclock
   ```

7. In a second terminal, upload the SBOMs:

   ```bash
   set -a; source .env; set +a
   ./scripts/upload-sboms.sh
   ```

8. Open http://127.0.0.1:8090.

| Variable | Default |
|---|---|
| `DT_URL` | `http://localhost:8080` |
| `KUBE_CONTEXT` | `kind-patchclock` |
| `LISTEN_ADDR` | `127.0.0.1:8090` |
| `SYNC_INTERVAL` | `1m` |
| `SLACK_WEBHOOK_URL` | unset, alerts off |
| `ALERT_STATE_FILE` | `.patchclock-alerts.json` |
| `WAIVERS_FILE` | `waivers.yaml` |
| `FIX_DAYS` | `30` |
| `DEADLINE_STATE_FILE` | `.patchclock-deadlines.json` |

## Known limits

- The clock starts when PatchClock first sees a finding, not when the CVE was published or the image deployed.
- No login, so it listens on localhost only.
- All teams share one Slack channel.
- Waivers are read from the local file, so a merged change applies after `git pull`.
- A failed alert is only logged, then retried at the next sync.
- SBOMs are uploaded by a script, not by the build pipeline.
- kind's built-in system images are not in a registry, so they stay Unknown.
- Findings with no severity rating are not shown unless they are known-exploited.
- A newly uploaded SBOM can briefly show "No critical found" while it is being analysed.
- The chart has one replica and no login. Reach the page with `kubectl port-forward`.

## Roadmap

- [x] Dashboard of exposed running images
- [x] CI pipeline with required security checks
- [x] Workload owners and Slack alerts
- [x] Time-limited waivers by pull request
- [x] Cosign signing and SBOM attestations
- [x] Signature check at deploy time with Kyverno
- [x] Prometheus and Grafana
- [x] Helm chart
- [ ] Terraform and EKS
