"""Read-only Google Cloud resource inventory checks."""
from __future__ import annotations
import os
from datetime import datetime, timezone, timedelta
from typing import Any, Iterable


def _scoped_resources(pages: Iterable[Any], attribute: str):
    for page in pages:
        for scope, scoped_list in (getattr(page, "items", {}) or {}).items():
            for resource in getattr(scoped_list, attribute, None) or []:
                yield scope, resource


def find_unattached_disks(pages: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for scope, disk in _scoped_resources(pages, "disks"):
        if getattr(disk, "users", None):
            continue
        name = getattr(disk, "name", None) or "unknown"
        resource_id = getattr(disk, "self_link", None) or name
        findings.append({"finding_key": f"gcp:persistent-disk:{resource_id}", "provider": "gcp",
            "resource_id": resource_id, "resource_name": name, "resource_type": "PersistentDisk",
            "reason": "Persistent disk has no VM users.",
            "location": scope.removeprefix("zones/").removeprefix("regions/"),
            "estimated_monthly_savings": None,
            "evidence": {"disk_type": getattr(disk, "type", None), "users": []}})
    return findings


def find_unused_external_addresses(pages: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for scope, address in _scoped_resources(pages, "addresses"):
        status = str(getattr(address, "status", "")).upper()
        address_type = str(getattr(address, "address_type", "")).upper()
        if status != "RESERVED" or address_type != "EXTERNAL" or getattr(address, "users", None):
            continue
        name = getattr(address, "name", None) or "unknown"
        resource_id = getattr(address, "self_link", None) or name
        findings.append({"finding_key": f"gcp:external-address:{resource_id}", "provider": "gcp",
            "resource_id": resource_id, "resource_name": name, "resource_type": "ExternalAddress",
            "reason": "Reserved external address has no users.",
            "location": scope.removeprefix("regions/"), "estimated_monthly_savings": None,
            "evidence": {"address": getattr(address, "address", None), "status": status}})
    return findings


def find_orphaned_snapshots(snapshots: Iterable[Any], disks: Iterable[Any]) -> list[dict[str, Any]]:
    disk_ids = {str(getattr(disk, "self_link", "")).casefold() for _, disk in _scoped_resources(disks, "disks")}
    findings = []
    for snapshot in snapshots:
        source = getattr(snapshot, "source_disk", None)
        if not source or str(source).casefold() in disk_ids:
            continue
        name = getattr(snapshot, "name", None) or "unknown"
        resource_id = getattr(snapshot, "self_link", None) or name
        locations = getattr(snapshot, "storage_locations", None) or []
        findings.append({"finding_key": f"gcp:snapshot:{resource_id}", "provider": "gcp", "resource_id": resource_id,
            "resource_name": name, "resource_type": "DiskSnapshot", "reason": "Snapshot source disk no longer exists.",
            "location": locations[0] if locations else None, "estimated_monthly_savings": None,
            "evidence": {"source_disk": source}})
    return findings


def find_stale_snapshots(snapshots: Iterable[Any], *, older_than_days: int = 90, now: datetime | None = None) -> list[dict[str, Any]]:
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=older_than_days)
    findings = []
    for snapshot in snapshots:
        created = getattr(snapshot, "creation_timestamp", None)
        if isinstance(created, str):
            try:
                created = datetime.fromisoformat(created.replace("Z", "+00:00"))
            except ValueError:
                continue
        if not isinstance(created, datetime):
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created > cutoff:
            continue
        name = getattr(snapshot, "name", None) or "unknown"
        resource_id = getattr(snapshot, "self_link", None) or name
        findings.append({"finding_key": f"gcp:stale-snapshot:{resource_id}", "provider": "gcp", "resource_id": resource_id,
            "resource_name": name, "resource_type": "DiskSnapshot",
            "reason": f"Snapshot is at least {older_than_days} days old; confirm its retention requirement.",
            "location": (getattr(snapshot, "storage_locations", None) or [None])[0], "estimated_monthly_savings": None,
            "evidence": {"creation_timestamp": created.isoformat(), "age_days": (cutoff - created).days + older_than_days}})
    return findings


def run_scan(project_id: str | None = None, *, disk_client: Any = None, address_client: Any = None, snapshot_client: Any = None) -> list[dict[str, Any]]:
    """Run read-only checks for one Google Cloud project."""
    project_id = (project_id or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT") or "").strip()
    if not project_id:
        raise ValueError("Set GOOGLE_CLOUD_PROJECT or pass --project.")
    if disk_client is None or address_client is None:
        from google.cloud import compute_v1
        disk_client = disk_client or compute_v1.DisksClient()
        address_client = address_client or compute_v1.AddressesClient()
        snapshot_client = snapshot_client or compute_v1.SnapshotsClient()
    disk_pages = list(disk_client.aggregated_list(project=project_id))
    findings = find_unattached_disks(disk_pages)
    findings.extend(find_unused_external_addresses(address_client.aggregated_list(project=project_id)))
    if snapshot_client is not None:
        snapshots = list(snapshot_client.list(project=project_id))
        findings.extend(find_orphaned_snapshots(snapshots, disk_pages))
        findings.extend(find_stale_snapshots(snapshots, older_than_days=int(os.getenv("SNAPSHOT_STALE_DAYS", "90"))))
    scanned_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding["scanned_at"] = scanned_at
        finding["scope"] = {"project_id": project_id}
    return findings
