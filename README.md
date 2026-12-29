# Open GCP Scanner

A read-only scanner using the official Google Cloud Compute, Storage, BigQuery, and Recommender SDKs for Python. It finds unattached persistent disks, unused reserved external addresses, orphaned and old snapshots, and active recommendations for idle and rightsized VMs, managed instance groups, disks, addresses, images, reservations, Cloud SQL instances, Cloud Run services, GKE clusters, Cloud Storage soft-delete costs, BigQuery partitioning/clustering opportunities, BigQuery slot commitment recommendations, active regional Compute Engine resource commitments, and Cloud Billing budgets with project filters and alert thresholds, actual service cost, a linear run-rate estimate (month-end by default; set COST_FORECAST_HORIZON_DAYS to 1 to 365 future days), daily cost anomaly findings and current-month committed-use discounted-spend coverage and, when configured, spend-based CUD utilization from a BigQuery billing export. Spend-based CUD purchase recommendations are currently console-only in Google Cloud; the supported Recommender API exposes resource-based CUD recommendations. Commitment coverage is the billed cost using a non-default consumption model divided by total billed cost. It is distinct from the optional commitment utilization finding. The GCP estimate extrapolates from completed days through the configured period end; it is not a native provider forecast. It shows normalized monthly savings when Google provides a cost projection. The scanner does not change resources; verify each finding before acting.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## Authenticate and scan

Uses Google Application Default Credentials. For local development run `gcloud auth application-default login`; in production use an attached service account or Workload Identity Federation. Set `GOOGLE_CLOUD_PROJECT` or pass the project explicitly. Enable the Recommender API and grant Compute and Storage read access plus permission to list the relevant Compute Engine, Cloud SQL, Cloud Run, GKE, and Cloud Storage recommendations (commonly through Recommender Viewer and the product-specific viewer roles). For regional Compute Engine commitment inventory, grant `compute.commitments.list`. For budget findings, also enable the Cloud Billing Budgets API and grant resourcemanager.projects.get on the project and billing.budgets.list on its billing account. Findings preserve calendar or custom periods, project/ancestor/service filters, credit treatment, and alert thresholds with current or forecasted spend basis. The Budget API returns configuration but not current spend or a forecast amount. For budgets filtered to exactly one scanned project, a configured billing export adds spend through the last completed day and a clearly labeled linear run-rate estimate, with common forecast fields for actual cost, remaining forecast cost, projected period total, currency, and period bounds. Account-wide, folder or organization, subaccount, and label-filtered budgets remain configuration-only.

```bash
export GOOGLE_CLOUD_PROJECT="my-project-id"
export GOOGLE_BILLING_EXPORT_TABLE="billing-project.billing_dataset.gcp_billing_export_v1_ACCOUNTID"
```

For projects billed through multiple billing accounts, set `GOOGLE_BILLING_EXPORT_TABLES` to a semicolon-separated project-to-export mapping, for example `project-a=billing-a.costs.gcp_billing_export_v1_A;project-b=billing-b.costs.gcp_billing_export_v1_B`. Each scanned project uses its mapped billing account export. The existing `GOOGLE_BILLING_EXPORT_TABLE` setting remains the single-table fallback.

To attach observed Compute Engine disk and snapshot costs, configure `GOOGLE_BILLING_RESOURCE_EXPORT_TABLES` with project-to-table entries that point to the Detailed usage export, for example `project-a=billing-project.billing_dataset.gcp_billing_export_resource_v1_ACCOUNTID`. The scanner matches `resource.global_name` and reports a last-completed-month cost only when one positive currency is present. Standard exports do not contain the resource field and are not queried for this feature.

To report service costs across all projects in a billing account, set `GOOGLE_BILLING_ACCOUNT_EXPORT_TABLES` to semicolon-separated billing-account-ID-to-export-table entries, for example `123456-ABCDEF-123456=billing-project.billing_dataset.gcp_billing_export_v1_123456-ABCDEF-123456`. Only mapped billing accounts linked to a scanned project are queried. Account-level findings include costs without a project, such as account-level charges, when those rows exist in the export.

```bash
open-gcp-scanner scan
open-gcp-scanner scan --output json > findings.json
```

Scan several projects in one run with `open-gcp-scanner scan --projects project-a,project-b`, or set `GOOGLE_CLOUD_PROJECTS`. Each finding records its project scope. Enable standard or detailed Cloud Billing export to BigQuery and grant the scanner BigQuery job and table read permissions in the export project; each billing-export query is capped at 10 GB processed. Commitment coverage requires the export to include `consumption_model` fields; legacy export schemas without those fields cannot provide this metric. To report true utilization for the newer CUD model, set `GOOGLE_CUD_FEE_SKU_IDS` to a comma-separated list of the applicable CUD fee SKU IDs from your billing export. The scanner uses Google's `FEE_UTILIZATION_OFFSET` credit formula and only reports rows matching those configured fee SKUs; do not use fee SKUs from another CUD product. For legacy spend-based CUDs, set both `GOOGLE_CUD_LEGACY_FEE_REGEX` and `GOOGLE_CUD_LEGACY_CREDIT_REGEX` to match the fee SKU description and credit name for one CUD product. The optional `GOOGLE_CUD_LEGACY_CREDIT_TYPE` defaults to `COMMITTED_USAGE_DISCOUNT_DOLLAR_BASE`. Legacy matching uses Google s commitment amount and converted credit formula; configure a separate scan mapping per product.

## API, scheduled scans, and finding history

Run the local API service. It scans every `SCAN_INTERVAL_HOURS` (default 6), stores scan and finding history in SQLite, and keeps finding status updates across later scans. `SNAPSHOT_STALE_DAYS` sets the snapshot review threshold (default 90 days).

```bash
open-gcp-scanner serve --projects project-a,project-b --host 127.0.0.1 --port 8000
```

Endpoints: `GET /health`, `GET /status`, `POST /scan`, `GET /findings` (optional `status` and `resource_type` filters), `PUT /findings/{finding_key}/status` with `{"status":"fixed"}` (also `open`, `dismissed`, `in_progress`), `GET /summary`, and `GET /scans`. Set `SCANNER_DATABASE` to change the database path. Keep the service on localhost unless it is protected by an authenticated reverse proxy.

Only list operations run. A disk or address may be intentionally retained, and charges vary by resource type and location. Findings are review prompts, not deletion instructions. No service-account key file is needed or accepted by the scanner itself.

## Docker

```bash
docker build -t open-gcp-scanner .
docker run --rm -p 8000:8000 -e GOOGLE_CLOUD_PROJECT="$GOOGLE_CLOUD_PROJECT" -v gcp-scanner-data:/data open-gcp-scanner
```

The image runs as a non-root user. Provide Application Default Credentials or Workload Identity Federation through the container platform. Protect the API with an authenticated proxy if exposing it beyond the host.

## Development

```bash
pip install -e '.[dev]'
pytest
```

MIT licensed.


Function inactivity checks query daily execution totals over FUNCTION_INACTIVITY_DAYS (default 30); every daily point must be present and zero. Grant cloudfunctions.functions.list and monitoring.timeSeries.list. Missing daily coverage is left unclassified.

Cloud Storage checks request at most one object per bucket. Grant storage.buckets.list and storage.objects.list; empty buckets are review prompts, not deletion instructions.

Pub/Sub inactivity checks use daily publish request, delivery, and acknowledgement totals over MESSAGE_INACTIVITY_DAYS (default 30); each requested metric must have a full daily window of zero values. Grant pubsub.topics.list, pubsub.subscriptions.list, and monitoring.timeSeries.list. Missing daily coverage remains unclassified.

Cloud Load Balancing request and Cloud NAT sent/received byte inactivity checks use daily aligned totals over NETWORK_INACTIVITY_DAYS (default 7) and require one point per day for every requested metric. Grant compute.forwardingRules.list, compute.routers.list, and monitoring.timeSeries.list. Unsupported, missing, or partial telemetry remains unknown.

Memorystore for Redis inactivity checks use daily maximum connected-client metrics over CACHE_INACTIVITY_DAYS (default 7) and require one daily point for every day in the window. Grant redis.instances.list and monitoring.timeSeries.list. Memorystore for Redis Cluster uses its cluster-level maximum_connected_clients metric over the same complete daily window; clusters are enumerated across regions with redis.clusters.list. Missing or partial coverage remains unknown.
Firestore database inactivity checks require zero daily read, write, and delete operation totals with a point for every day in DATABASE_INACTIVITY_DAYS (default 30). Grant datastore.databases.list and monitoring.timeSeries.list; missing or partial metric coverage leaves the database unknown. AlloyDB instance inactivity checks require zero daily maximum active and idle connection metrics for every day in the same window. Grant alloydb.instances.list and monitoring.timeSeries.list; missing metric coverage remains unknown. Cloud Spanner database inactivity checks require zero daily maximum API request rate for every day in the same window. Grant spanner.instances.list, spanner.databases.list, and monitoring.timeSeries.list; missing metric coverage remains unknown. Bigtable table inactivity checks require zero daily request counts across all clusters for every day in the same window. Grant bigtable.instances.list, bigtable.tables.list, and monitoring.timeSeries.list; missing metric coverage remains unknown.

Compute Engine VM inactivity checks query CPU utilization over VM_CPU_LOOKBACK_DAYS (default 7) and report mean utilization below VM_LOW_CPU_THRESHOLD_PERCENT (default 5). Missing series remain unknown.


Secret Manager access-age checks are opt-in with GCP_SECRET_ACCESS_LOGS_CONFIRMED=true and use SECRET_ACCESS_LOOKBACK_DAYS (default 90). Enable and retain Secret Manager Data Access audit logs first; absent audit records cannot distinguish disabled logging from no access. Grant secretmanager.secrets.list and logging.logEntries.list.


Cloud SQL inactivity checks query daily mean connection counts over DATABASE_INACTIVITY_DAYS (default 30). PostgreSQL uses num_backends; MySQL and SQL Server use database/network/connections. At least one datapoint per day is required and missing series remain unknown. Grant Cloud SQL instance list, monitoring time-series list, and the Cloud SQL Admin API.

## Automated releases

The monthly release workflow runs package smoke checks and creates a patch release when the repository has changes since its previous release. It can also be started manually from GitHub Actions. Each release sends a summary through the CloudBananaPepper contact API. Configure these repository Actions secrets for email delivery:

- `CONTACT_ALERT_API_URL`: the contact API's `/internal/alert` endpoint.
- `CONTACT_ALERT_SECRET`: the matching internal alert secret.
