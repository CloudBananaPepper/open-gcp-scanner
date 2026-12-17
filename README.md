# Open GCP Scanner

A read-only CLI using the official Google Cloud Compute SDK for Python. It currently finds unattached persistent disks and unused reserved external addresses. It does not change resources or estimate savings; verify each resource and its actual billing before acting.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## Authenticate and scan

Uses Google Application Default Credentials. For local development run `gcloud auth application-default login`; in production use an attached service account or Workload Identity Federation. Set `GOOGLE_CLOUD_PROJECT` or pass the project explicitly. Grant Compute Viewer or narrower read-only permissions.

```bash
export GOOGLE_CLOUD_PROJECT="my-project-id"
open-gcp-scanner scan
open-gcp-scanner scan --output json > findings.json
```

Only list operations run. A disk or address may be intentionally retained, and charges vary by resource type and location. Findings are review prompts, not deletion instructions. No service-account key file is needed or accepted by the scanner itself.

## Development

```bash
pip install -e '.[dev]'
pytest
```

MIT licensed.
