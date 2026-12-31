# PatchClock

PatchClock answers one question: **which of the images running in my cluster right now have critical or known-exploited vulnerabilities, and what do I fix first?**

A scan in CI tells you what was wrong on the day you built an image. New CVEs are published after it is deployed. PatchClock matches what is running against vulnerability data that keeps updating.

It runs on a local [kind](https://kind.sigs.k8s.io/) cluster and on Amazon EKS. Jump to [Run it locally](#run-it-locally) or [Run it on EKS](#run-it-on-eks).

![PatchClock dashboard on EKS: an overdue known-exploited finding at the top, summary cards and the list of running containers](docs/dashboard-eks.png)

## The dashboard

- **Fix first** names the finding with the earliest deadline, with its workload, image and owner.
- The **Overdue**, **Known exploited**, **Exposed** and **Unknown** cards filter the table. Click a selected card again to clear it.
- Containers with no scan data are folded into one "not checked" line, so they stay counted without filling the page.
- Each CVE links to NVD, or to OSV for distribution and GitHub advisories.
- Light by default, with a dark theme. The page refreshes itself every 30 seconds and warns you when its data is out of date.

## How it works

```mermaid
flowchart LR
    K[Kubernetes API] -->|running image digests| P[PatchClock]
    S[Trivy<br>script or CronJob] -->|SBOM per image| D[Dependency-Track]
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

![Slack alerts grouped by owning team](docs/slack-alert.png)

## Deadlines

Every listed finding must be fixed within 30 days of PatchClock first seeing it (`FIX_DAYS`). A known-exploited one is due on [CISA's date](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) if that is earlier, which for an old CVE can already be in the past. The dashboard shows what is due next, Slack reports a finding once more when it becomes overdue, and Prometheus alerts on it. A waiver does not restart the clock. A finding is forgotten 30 days after it was last seen.

## Waivers

Add an entry to [`waivers.yaml`](waivers.yaml) in a pull request: CVE, namespace, workload, reason and expiry date. The `test` check rejects a missing reason, a misspelled field or a date more than 90 days ahead. When a waiver expires the finding returns and its owner is alerted again. Known-exploited findings cannot be waived.

## Run it locally

You need Docker (at least 6 GB of memory), Go 1.27, kubectl, kind and Trivy. Helm is only needed to run PatchClock inside the cluster.

### 1. Get the code and create a cluster

```bash
git clone https://github.com/rahulsharma-rks/patchclock.git
cd patchclock
kind create cluster --name patchclock
kubectl apply -f deploy/demo/workloads.yaml
```

### 2. Start Dependency-Track

```bash
docker compose -f deploy/dtrack/docker-compose.yml up -d
```

### 3. Set up Dependency-Track

1. Open http://localhost:8081 and sign in (`admin` / `admin`, then change it).
2. Under **Administration**, enable the NVD and OSV vulnerability sources (OSV ecosystems: Debian, Alpine, Maven) and run **Mirror now**.
3. **Wait for mirroring to finish.** Until it has, scanned images can show "No critical found" because there is nothing to match them against.
4. Create a team with `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY`, and generate an API key.

### 4. Start PatchClock

Put these in a `.env` file, which Git ignores:

```bash
DT_API_KEY=your-key
DT_URL=http://localhost:8080
KUBE_CONTEXT=kind-patchclock
```

```bash
set -a; source .env; set +a
go run ./cmd/patchclock
```

### 5. Upload the SBOMs

In a second terminal:

```bash
set -a; source .env; set +a
./scripts/upload-sboms.sh
```

Open http://127.0.0.1:8090.

### Optional: run PatchClock inside kind

Stop `go run` first. This installs the signed image with the Helm chart, using a read-only service account. The pod reaches Dependency-Track on your machine through `host.docker.internal`, which Docker Desktop provides. SBOMs are still uploaded with the script.

```bash
set -a; source .env; set +a
kubectl create namespace patchclock
kubectl -n patchclock create secret generic patchclock \
  --from-literal=DT_API_KEY="$DT_API_KEY" \
  --from-literal=SLACK_WEBHOOK_URL="$SLACK_WEBHOOK_URL"
DIGEST=$(docker buildx imagetools inspect ghcr.io/rahulsharma-rks/patchclock:main --format '{{.Manifest.Digest}}')
helm install patchclock deploy/chart/patchclock -n patchclock \
  --set image.digest=$DIGEST \
  --set-file waivers=waivers.yaml --wait
kubectl -n patchclock port-forward deployment/patchclock 8090:8090
```

### Clean up

```bash
kind delete cluster --name patchclock
docker compose -f deploy/dtrack/docker-compose.yml down -v
```

`down -v` also deletes the mirrored vulnerability data and your API key.

## Run it on EKS

[`deploy/terraform`](deploy/terraform) creates a VPC and an EKS cluster with two `m7i-flex.large` nodes and one NAT gateway, and [`deploy/eks`](deploy/eks) runs Dependency-Track inside it. **This costs money for as long as it exists.** It is meant to be created, tried and destroyed the same day.

You need an AWS account with the AWS CLI signed in, Terraform 1.5.7 or later, kubectl, Helm and Docker. Run every command from the repository root. The region is `ap-south-1`; to change it, set `region` in `terraform.tfvars` and in the `aws` commands below.

### 1. Create the cluster

Only your own public IP can reach the cluster API.

```bash
echo "allowed_cidr = \"$(curl -s https://checkip.amazonaws.com)/32\"" > deploy/terraform/terraform.tfvars
terraform -chdir=deploy/terraform init
terraform -chdir=deploy/terraform plan -out=patchclock.tfplan
terraform -chdir=deploy/terraform apply patchclock.tfplan
aws eks update-kubeconfig --region ap-south-1 --name patchclock --alias patchclock-eks
kubectl config use-context patchclock-eks
kubectl get nodes
```

### 2. Install Dependency-Track

A new cluster has no default storage class, so that goes in first.

```bash
kubectl apply -f deploy/eks/storageclass.yaml
kubectl create namespace dtrack
kubectl -n dtrack create secret generic dtrack-db --from-literal=password="$(openssl rand -hex 16)"
kubectl apply -f deploy/eks/dtrack.yaml
kubectl -n dtrack rollout status deployment/apiserver --timeout=10m
```

Run these in two more terminals, after stopping the local Dependency-Track if it is using the same ports:

```bash
kubectl --context patchclock-eks -n dtrack port-forward service/dtrack-apiserver 8080:8080
```

```bash
kubectl --context patchclock-eks -n dtrack port-forward deployment/frontend 8081:8080
```

Now do [step 3 of the local guide](#3-set-up-dependency-track) at http://localhost:8081, including the wait for mirroring.

### 3. Add Kyverno and the demo workloads

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm install kyverno kyverno/kyverno -n kyverno --create-namespace --wait
kubectl apply -f deploy/kyverno/verify-patchclock-image.yaml
kubectl apply -f deploy/demo/workloads.yaml
```

### 4. Install PatchClock and scan

Run the first line on its own and paste the API key at the blank prompt. For Slack alerts, set `SLACK_WEBHOOK_URL` first.

```bash
read -rs DT_API_KEY
```

```bash
kubectl create namespace patchclock
kubectl -n patchclock create secret generic patchclock \
  --from-literal=DT_API_KEY="$DT_API_KEY" \
  --from-literal=SLACK_WEBHOOK_URL="$SLACK_WEBHOOK_URL"
DIGEST=$(docker buildx imagetools inspect ghcr.io/rahulsharma-rks/patchclock:main --format '{{.Manifest.Digest}}')
helm install patchclock deploy/chart/patchclock -n patchclock \
  --set image.digest=$DIGEST \
  --set dtUrl=http://dtrack-apiserver.dtrack:8080 \
  --set sbomUpload.enabled=true \
  --set-file waivers=waivers.yaml --wait
kubectl -n patchclock create job sbom-first --from=cronjob/patchclock-sbom
kubectl -n patchclock wait --for=condition=complete job/sbom-first --timeout=15m
kubectl -n patchclock port-forward deployment/patchclock 8090:8090
```

Open http://127.0.0.1:8090. Dependency-Track may need a few minutes to analyse what was uploaded. After that, the CronJob scans every six hours. EKS's own system images are in a private registry, so they show as Unknown.

### 5. Destroy everything

Delete the namespaces first, or their disks stay behind and keep billing.

```bash
kubectl config use-context patchclock-eks
kubectl delete -f deploy/kyverno/verify-patchclock-image.yaml
helm uninstall patchclock -n patchclock
helm uninstall kyverno -n kyverno
kubectl delete namespace patchclock dtrack demo kyverno
kubectl get pv
```

When the last command reports `No resources found`:

```bash
terraform -chdir=deploy/terraform destroy
```

Then check that nothing is left. All three should come back empty, unless you have other resources in the region:

```bash
aws eks list-clusters --region ap-south-1
aws ec2 describe-volumes --region ap-south-1 --filters Name=status,Values=available --query 'Volumes[].VolumeId'
aws ec2 describe-nat-gateways --region ap-south-1 --filter Name=state,Values=available --query 'NatGateways[].NatGatewayId'
```

### Upgrading

Each merge to `main` publishes a new image. Deploy it with its digest:

```bash
DIGEST=$(docker buildx imagetools inspect ghcr.io/rahulsharma-rks/patchclock:main --format '{{.Manifest.Digest}}')
helm upgrade patchclock deploy/chart/patchclock -n patchclock \
  --reset-then-reuse-values --set image.digest=$DIGEST
```

A merged waiver takes effect the same way: `git pull`, then `helm upgrade` with `--reuse-values --set-file waivers=waivers.yaml`.

## Configuration

When run from source, these environment variables change the defaults. In the cluster, use the chart's [values](deploy/chart/patchclock/values.yaml).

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

## Metrics

PatchClock serves Prometheus metrics at `/metrics`. To run Prometheus and Grafana next to it:

```bash
docker compose -f deploy/monitoring/docker-compose.yml up -d
```

Grafana is at http://localhost:3000 (`admin` / `admin`, then change it) with a PatchClock dashboard. Alert rules show at http://localhost:9090/alerts; no Alertmanager is set up, so they do not send notifications.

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

Tested with Kyverno 1.20.0 on kind and EKS. On kind, an unsigned image pushed under the same name is rejected:

```text
Error from server: admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-patchclock-image" denied the request:
Policy verify-patchclock-image failed: image is not signed by the PatchClock CI workflow on main
```

The policy covers PatchClock images in the `demo` and `patchclock` namespaces only. Other images are not checked.

## Decisions worth explaining

- **A failed sync is shown, not hidden.** The page keeps the last results and says they may be out of date.
- **KEV is checked inside PatchClock.** Debian and Alpine advisories such as `DEBIAN-CVE-2024-4741` name their CVE as `upstream`, not as an alias, so Dependency-Track did not link them. PatchClock reads the CVE ID from the advisory name and checks it against CISA's list. If the list has never loaded, the sync fails instead of showing zero.
- **The CI gate blocks merges.** Tests, Gitleaks, gosec, govulncheck, Hadolint and Trivy are all required checks. On its first run, govulncheck found a reachable flaw in `golang.org/x/net` (GO-2026-7051), fixed by upgrading.

![Pull request blocked by a failing required check](docs/merge-blocked.png)

## Known limits

- The clock starts when PatchClock first sees a finding, not when the CVE was published or the image deployed.
- With no vulnerability data mirrored yet, a scanned image shows "No critical found" instead of Unknown.
- A newly uploaded SBOM can briefly show "No critical found" while it is being analysed.
- A newly deployed image stays Unknown until the next scan, up to six hours in the cluster.
- The CronJob cannot pull from private registries, including the one holding EKS's system images.
- kind's built-in system images are not in a registry, so they stay Unknown.
- Findings with no severity rating are not shown unless they are known-exploited.
- No login and one replica. Reach the page with `kubectl port-forward`.
- All teams share one Slack channel.
- Waivers come from a file: run from source it applies after `git pull`, and in the cluster after `helm upgrade`.
- A failed alert is only logged, then retried at the next sync.

## Development

```bash
gofmt -l .
go vet ./...
go test -race ./...
```

CI runs these plus Gitleaks, gosec, govulncheck, Hadolint and Trivy on every pull request.
