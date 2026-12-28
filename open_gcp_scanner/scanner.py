"""Read-only Google Cloud resource inventory checks."""
from __future__ import annotations
import calendar
import os
import re
from datetime import date, datetime, timezone, timedelta
from typing import Any, Iterable



class ScanFindings(list):
    """Findings from a scan, including non-fatal service errors."""

    def __init__(self, values=(), *, errors=None):
        super().__init__(values)
        self.errors = list(errors or [])


def _collect(findings, errors, label, operation):
    try:
        findings.extend(operation())
        return True
    except Exception as exc:
        errors.append(f"{label}: {exc}")
        return False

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


def find_resource_commitments(commitments, project_id, region):
    findings = []
    for commitment in commitments:
        name = getattr(commitment, "name", None) or "unknown"
        status = getattr(commitment, "status", None)
        status = getattr(status, "name", status)
        resources = []
        for resource in getattr(commitment, "resources", None) or []:
            amount = getattr(resource, "amount", None)
            try:
                amount = int(amount) if amount is not None else None
            except (TypeError, ValueError):
                pass
            kind = getattr(resource, "type", None)
            resources.append({"type": getattr(kind, "name", kind), "amount": amount,
                "accelerator_type": getattr(resource, "accelerator_type", None)})
        findings.append({"finding_key": f"gcp:resource-commitment:{project_id}:{region}:{name}",
            "provider": "gcp", "resource_id": f"projects/{project_id}/regions/{region}/commitments/{name}",
            "resource_name": name, "resource_type": "ResourceCommitment",
            "reason": f"Compute Engine resource commitment is {str(status or 'unknown').lower()} in {region}.",
            "location": region, "estimated_monthly_savings": None,
            "evidence": {"commitment_type": "ResourceBased", "status": status,
                "plan": getattr(commitment, "plan", None), "category": getattr(commitment, "category", None),
                "start_timestamp": getattr(commitment, "start_timestamp", None),
                "end_timestamp": getattr(commitment, "end_timestamp", None), "resources": resources},
            "scope": {"project_id": project_id, "region": region}})
    return findings


def find_cost_recommendations(recommendations: Iterable[Any], location: str) -> list[dict[str, Any]]:
    findings = []
    for recommendation in recommendations:
        state_info = getattr(recommendation, "state_info", None)
        state = getattr(state_info, "state", None)
        state = getattr(state, "name", state)
        if state and str(state).upper() not in ("ACTIVE", "1"):
            continue
        name = getattr(recommendation, "name", None) or "unknown"
        targets = list(getattr(recommendation, "target_resources", None) or [])
        resource_id = targets[0] if targets else name
        resource_name = resource_id.rsplit("/", 1)[-1]
        subtype = getattr(recommendation, "recommender_subtype", None) or "CostOptimization"
        recommender_id = name.split("/recommenders/", 1)[-1].split("/", 1)[0] if "/recommenders/" in name else subtype
        projection = getattr(getattr(recommendation, "primary_impact", None), "cost_projection", None)
        money = (getattr(projection, "cost_in_local_currency", None) or getattr(projection, "cost", None)) if projection else None
        duration = getattr(projection, "duration", None) if projection else None
        duration_seconds = (getattr(duration, "seconds", 0) or 0) + (getattr(duration, "nanos", 0) or 0) / 1_000_000_000 if duration else 0
        amount = (getattr(money, "units", 0) or 0) + (getattr(money, "nanos", 0) or 0) / 1_000_000_000 if money else None
        monthly_savings = (-amount * (30 * 24 * 60 * 60) / duration_seconds) if amount is not None and amount < 0 and duration_seconds > 0 else None
        last_refresh = getattr(recommendation, "last_refresh_time", None)
        if hasattr(last_refresh, "ToJsonString"):
            last_refresh = last_refresh.ToJsonString()
        elif last_refresh is not None:
            last_refresh = str(last_refresh)
        findings.append({"finding_key": f"gcp:recommender:{name}", "provider": "gcp", "resource_id": resource_id,
            "resource_name": resource_name, "resource_type": recommender_id,
            "reason": getattr(recommendation, "description", None) or f"Google Cloud recommends reviewing {subtype}.",
            "location": location, "estimated_monthly_savings": round(monthly_savings, 2) if monthly_savings is not None else None,
            "evidence": {"recommendation_id": name, "recommender_id": recommender_id, "target_resources": targets,
                         "recommender_subtype": subtype, "state": str(state) if state is not None else None,
                         "priority": str(getattr(recommendation, "priority", "")), "last_refresh_time": last_refresh,
                         "projected_cost": amount, "projected_cost_currency": getattr(money, "currency_code", None) if money else None,
                         "projected_cost_duration_seconds": duration_seconds or None}})
    return findings


def resolve_billing_export_table(project_id: str, configured: str | None = None) -> str:
    """Resolve a single export table or a semicolon-separated project=table map."""
    raw = (configured or os.getenv("GOOGLE_BILLING_EXPORT_TABLES", "")).strip()
    if not raw:
        return os.getenv("GOOGLE_BILLING_EXPORT_TABLE", "").strip()
    if "=" not in raw:
        return raw
    mapping = {}
    for entry in raw.split(";"):
        project, separator, table = entry.strip().partition("=")
        if not separator or not project or not table or not re.fullmatch(r"[A-Za-z0-9-]+", project):
            raise ValueError("GOOGLE_BILLING_EXPORT_TABLES entries must be project-id=project.dataset.table separated by semicolons.")
        if project in mapping:
            raise ValueError(f"Duplicate billing export mapping for project {project}.")
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", table):
            raise ValueError(f"Invalid BigQuery billing export table for project {project}.")
        mapping[project] = table
    if project_id not in mapping:
        raise ValueError(f"Project {project_id} is not mapped to a BigQuery billing export table.")
    return mapping[project_id]



def resolve_billing_account_export_tables(configured: str | None = None) -> dict[str, str]:
    raw = (configured if configured is not None else os.getenv("GOOGLE_BILLING_ACCOUNT_EXPORT_TABLES", "")).strip()
    mapping = {}
    if not raw:
        return mapping
    for entry in raw.split(";"):
        account, separator, table = entry.strip().partition("=")
        account = account.removeprefix("billingAccounts/")
        if not separator or not re.fullmatch(r"[A-Za-z0-9-]+", account):
            raise ValueError("GOOGLE_BILLING_ACCOUNT_EXPORT_TABLES entries must be billing-account-id=project.dataset.table separated by semicolons.")
        if account in mapping:
            raise ValueError(f"Duplicate billing export mapping for account {account}.")
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", table):
            raise ValueError(f"Invalid billing export table for account {account}.")
        mapping[account] = table
    return mapping


def resolve_resource_billing_export_table(project_id: str, configured: str | None = None) -> str:
    raw = (configured if configured is not None else os.getenv("GOOGLE_BILLING_RESOURCE_EXPORT_TABLES", "")).strip()
    if not raw:
        return ""
    if "=" not in raw:
        table = raw
    else:
        mapping = {}
        for entry in raw.split(";"):
            project, separator, table = entry.strip().partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z0-9-]+", project):
                raise ValueError("GOOGLE_BILLING_RESOURCE_EXPORT_TABLES entries must be project-id=project.dataset.detailed-table separated by semicolons.")
            if project in mapping:
                raise ValueError(f"Duplicate resource billing export mapping for project {project}.")
            if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", table):
                raise ValueError(f"Invalid detailed billing export table for project {project}.")
            mapping[project] = table
        table = mapping.get(project_id, "")
    if table and not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", table):
        raise ValueError("GOOGLE_BILLING_RESOURCE_EXPORT_TABLES must reference project.dataset.table.")
    return table


def build_resource_cost_query(export_table: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("Detailed billing export table must be project.dataset.table without SQL quoting.")
    return "".join([
        "SELECT resource.global_name AS resource_id, currency, ",
        "SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0)) AS total_cost FROM ",
        chr(96), export_table, chr(96), " WHERE project.id = @project_id ",
        "AND service.description = 'Compute Engine' AND resource.global_name IS NOT NULL ",
        "AND usage_start_time >= TIMESTAMP(DATE_SUB(DATE_TRUNC(CURRENT_DATE(), MONTH), INTERVAL 1 MONTH)) ",
        "AND usage_start_time < TIMESTAMP(DATE_TRUNC(CURRENT_DATE(), MONTH)) ",
        "GROUP BY resource_id, currency ORDER BY total_cost DESC"])


def _compute_resource_key(resource_id):
    value = str(resource_id or "").casefold()
    marker = "/projects/"
    if marker in value:
        project_and_path = value.split(marker, 1)[1]
        _, separator, resource_path = project_and_path.partition("/")
        return resource_path if separator else project_and_path
    return value.lstrip("/")


def apply_resource_cost_estimates(findings, rows, export_table):
    costs = {}
    for row in rows:
        get = row.get if isinstance(row, dict) else lambda key: getattr(row, key, None)
        resource_id, currency, amount = get("resource_id"), get("currency"), get("total_cost")
        if resource_id and currency and amount is not None:
            resource_key = _compute_resource_key(resource_id)
            costs.setdefault(resource_key, {}).setdefault(str(currency), 0.0)
            costs[resource_key][str(currency)] += float(amount)
    for finding in findings:
        if finding.get("resource_type") not in ("PersistentDisk", "DiskSnapshot"):
            continue
        resource_costs = costs.get(_compute_resource_key(finding.get("resource_id")), {})
        if len(resource_costs) != 1:
            continue
        currency, amount = next(iter(resource_costs.items()))
        if amount <= 0:
            continue
        finding["estimated_monthly_savings"] = round(amount, 2)
        finding.setdefault("evidence", {}).update({
            "actual_monthly_cost": round(amount, 2), "cost_currency": currency,
            "cost_period": "previous calendar month", "cost_source": "GCP detailed billing export by resource.global_name",
            "billing_export_table": export_table})


def build_service_cost_query(export_table: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("GOOGLE_BILLING_EXPORT_TABLE must be project.dataset.table without SQL quoting.")
    return "".join([
        "SELECT COALESCE(service.description, 'Unknown') AS service_name, currency, "
        "SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0)) AS total_cost ",
        "FROM ", chr(96), export_table, chr(96), " ",
        "WHERE project.id = @project_id AND usage_start_time >= ",
        "TIMESTAMP(DATE_SUB(DATE_TRUNC(CURRENT_DATE(), MONTH), INTERVAL 1 MONTH)) ",
        "AND usage_start_time < TIMESTAMP(DATE_TRUNC(CURRENT_DATE(), MONTH)) ",
        "GROUP BY service_name, currency ORDER BY total_cost DESC"])



def build_billing_account_service_cost_query(export_table: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("GOOGLE_BILLING_ACCOUNT_EXPORT_TABLES table must be project.dataset.table without SQL quoting.")
    return "".join([
        "SELECT COALESCE(service.description, 'Unknown') AS service_name, currency, ",
        "SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0)) AS total_cost FROM ",
        chr(96), export_table, chr(96), " WHERE billing_account_id = @billing_account_id AND usage_start_time >= ",
        "TIMESTAMP(DATE_SUB(DATE_TRUNC(CURRENT_DATE(), MONTH), INTERVAL 1 MONTH)) ",
        "AND usage_start_time < TIMESTAMP(DATE_TRUNC(CURRENT_DATE(), MONTH)) ",
        "GROUP BY service_name, currency ORDER BY total_cost DESC"])


def build_monthly_forecast_query(export_table: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("GOOGLE_BILLING_EXPORT_TABLE must be project.dataset.table without SQL quoting.")
    return "".join(["SELECT currency, SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0)) AS actual_cost FROM ", chr(96), export_table, chr(96), " WHERE project.id = @project_id AND usage_start_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) AND usage_start_time < TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), DAY) GROUP BY currency"])


def build_budget_actual_spend_query(export_table, credit_types_treatment=None):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("Invalid billing export table.")
    treatment=(credit_types_treatment or "INCLUDE_ALL_CREDITS").upper()
    if treatment == "EXCLUDE_ALL_CREDITS": spend="SUM(cost)"
    elif treatment == "INCLUDE_SPECIFIED_CREDITS":
        spend="SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit WHERE credit.type IN UNNEST(@credit_types)), 0))"
    elif treatment in ("INCLUDE_ALL_CREDITS", "CREDIT_TYPES_TREATMENT_UNSPECIFIED"):
        spend="SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0))"
    else: raise ValueError("Unsupported budget credit types treatment.")
    return "".join(["SELECT currency, ",spend," AS actual_spend FROM ",chr(96),export_table,chr(96),
        " WHERE project.id = @project_id AND DATE(usage_start_time) BETWEEN @start_date AND @end_date",
        " AND (@service_filter_disabled OR service.id IN UNNEST(@service_ids)) GROUP BY currency"])



def budget_period_bounds(evidence, today=None):
    today=today or datetime.now(timezone.utc).date(); completed=today-timedelta(days=1)
    period=evidence.get("calendar_period")
    if period == "MONTH":
        start=today.replace(day=1); end=date(today.year,today.month,calendar.monthrange(today.year,today.month)[1])
    elif period == "QUARTER":
        month=((today.month-1)//3)*3+1; start=date(today.year,month,1); end_month=month+2
        end=date(today.year,end_month,calendar.monthrange(today.year,end_month)[1])
    elif period == "YEAR": start=date(today.year,1,1); end=date(today.year,12,31)
    elif evidence.get("custom_period_start"):
        try:
            start=date.fromisoformat(evidence["custom_period_start"])
            end=date.fromisoformat(evidence["custom_period_end"]) if evidence.get("custom_period_end") else None
        except (TypeError,ValueError): return None
    else: return None
    if start>completed: return None
    actual_end=min(end or completed,completed)
    if actual_end<start: return None
    return start,actual_end,end


def apply_budget_actual_spend(finding, rows, export_table, period_start, actual_end, period_end):
    evidence=finding.setdefault("evidence",{}); budget_currency=evidence.get("amount_currency"); parsed=[]
    for row in rows:
        get=row.get if isinstance(row,dict) else lambda key:getattr(row,key,None)
        if get("currency") and get("actual_spend") is not None:
            parsed.append((str(get("currency")),float(get("actual_spend"))))
    currencies={currency for currency,_ in parsed}
    if budget_currency:
        if any(currency!=str(budget_currency) for currency,_ in parsed): return
        currency=str(budget_currency)
    elif len(currencies)==1: currency=next(iter(currencies))
    else: return
    actual=sum(value for curr,value in parsed if curr==currency)
    evidence.update({"actual_spend":round(actual,2),"actual_spend_currency":currency,
        "actual_spend_through":actual_end.isoformat(),"actual_spend_source":"Google Cloud Billing export",
        "billing_export_table":export_table})
    amount=evidence.get("budget_amount")
    if amount is not None and float(amount)>0: evidence["actual_spend_percent"]=round(actual/float(amount)*100,2)
    if period_end and actual_end<period_end:
        elapsed=(actual_end-period_start).days+1; period_days=(period_end-period_start).days+1
        if elapsed>0:
            evidence.update({"forecasted_spend":round(actual/elapsed*period_days,2),
                "forecast_basis":"linear run-rate from completed billing days",
                "forecast_days_observed":elapsed,"forecast_period_days":period_days})



def enrich_project_budget_actual_spend(findings, project_id, export_table, bigquery_client):
    errors=[]
    for finding in findings:
        if finding.get("resource_type") != "CostBudget": continue
        evidence=finding.get("evidence",{}); projects=evidence.get("projects",[])
        if (len(projects)!=1 or projects[0] not in (project_id,f"projects/{project_id}")
                or evidence.get("resource_ancestors") or evidence.get("subaccounts") or evidence.get("labels")):
            continue
        bounds=budget_period_bounds(evidence)
        if bounds is None: continue
        start,end,period_end=bounds
        try:
            from google.cloud import bigquery
            services=[str(value).removeprefix("services/") for value in evidence.get("services",[])]
            credit_types=evidence.get("credit_types",[])
            treatment=evidence.get("credit_types_treatment")
            sql=build_budget_actual_spend_query(export_table,treatment)
            parameters=[
                bigquery.ScalarQueryParameter("project_id","STRING",project_id),
                bigquery.ScalarQueryParameter("start_date","DATE",start),
                bigquery.ScalarQueryParameter("end_date","DATE",end),
                bigquery.ScalarQueryParameter("service_filter_disabled","BOOL",not bool(services)),
                bigquery.ArrayQueryParameter("service_ids","STRING",services),
            ]
            if treatment=="INCLUDE_SPECIFIED_CREDITS":
                parameters.append(bigquery.ArrayQueryParameter("credit_types","STRING",credit_types))
            table=bigquery_client.get_table(export_table)
            config=bigquery.QueryJobConfig(query_parameters=parameters,maximum_bytes_billed=10_000_000_000)
            job=bigquery_client.query(sql,job_config=config,location=getattr(table,"location",None))
            apply_budget_actual_spend(finding,job.result(),export_table,start,end,period_end)
        except Exception as exc:
            errors.append(f"Cloud Billing project budget actual spend {finding.get('resource_id')}: {exc}")
    return errors


def build_commitment_coverage_query(export_table):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("GOOGLE_BILLING_EXPORT_TABLE must be project.dataset.table without SQL quoting.")
    return "".join(["SELECT currency, SUM(cost) AS total_cost, ",
        "SUM(IF(consumption_model.id IS NOT NULL AND consumption_model.description != 'Default', cost, 0)) AS covered_cost FROM ",
        chr(96), export_table, chr(96), " WHERE project.id = @project_id ",
        "AND usage_start_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) GROUP BY currency"])


def build_cud_utilization_query(export_table):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("Invalid billing export table.")
    return "".join(["SELECT currency, subscription.instance_id AS subscription_instance_id, ",
        "COALESCE((SELECT label.value FROM UNNEST(labels) AS label WHERE label.key = 'goog-originating-service-id'), service.id) AS service_id, ",
        "SUM(cost) AS commitment_cost, ",
        "SUM(IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit WHERE credit.type = 'FEE_UTILIZATION_OFFSET'), 0)) AS fee_utilization_offset ",
        "FROM ", chr(96), export_table, chr(96), " WHERE project.id = @project_id ",
        "AND usage_start_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) ",
        "AND sku.id IN UNNEST(@fee_sku_ids) GROUP BY currency, subscription_instance_id, service_id"])


def build_legacy_cud_utilization_query(export_table):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("Invalid billing export table.")
    return "".join(["WITH fee AS (SELECT currency, invoice.month AS invoice_month, ",
        "SUM(usage.amount_in_pricing_units / 100) AS commitment_amount FROM ",
        chr(96), export_table, chr(96), " WHERE project.id = @project_id ",
        "AND usage_start_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) ",
        "AND REGEXP_CONTAINS(sku.description, @fee_regex) GROUP BY currency, invoice_month), ",
        "credit AS (SELECT currency, invoice.month AS invoice_month, ",
        "ABS(SUM(credit.amount / currency_conversion_rate)) AS utilized_amount FROM ",
        chr(96), export_table, chr(96), ", UNNEST(credits) AS credit ",
        "WHERE project.id = @project_id AND usage_start_time >= TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), MONTH) ",
        "AND credit.type = @credit_type AND REGEXP_CONTAINS(credit.full_name, @credit_regex) ",
        "GROUP BY currency, invoice_month) SELECT fee.currency, fee.invoice_month, ",
        "fee.commitment_amount, IFNULL(credit.utilized_amount, 0) AS utilized_amount ",
        "FROM fee LEFT JOIN credit USING (currency, invoice_month)"])


def find_cud_utilization(rows, project_id, export_table):
    findings = []
    for row in rows:
        get = row.get if isinstance(row, dict) else lambda key: getattr(row, key, None)
        cost = float(get("commitment_cost") or 0)
        offset = float(get("fee_utilization_offset") or 0)
        if cost <= 0:
            continue
        pct = abs(offset) / cost * 100
        sub = get("subscription_instance_id") or "unknown"
        service = get("service_id") or "unknown"
        currency = get("currency") or "unknown"
        findings.append({"finding_key": f"gcp:cud-utilization:{project_id}:{sub}:{service}:{currency}",
            "provider": "gcp", "resource_id": f"{project_id}/commitments/{sub}/{service}",
            "resource_name": f"Google Cloud committed use discount ({service})",
            "resource_type": "CommitmentUtilization",
            "reason": f"Committed-use discount utilization is {pct:.1f}% for the current month.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"commitment_type": "SpendBasedCUD", "subscription_instance_id": sub,
                "service_id": service, "commitment_cost": round(cost, 6),
                "fee_utilization_offset": round(offset, 6), "utilization_percent": round(pct, 2),
                "currency": currency, "period": "current calendar month",
                "utilization_basis": "absolute FEE_UTILIZATION_OFFSET / commitment fee",
                "billing_export_table": export_table}, "scope": {"project_id": project_id}})
    return findings


def find_legacy_cud_utilization(rows, project_id, export_table):
    findings = []
    for row in rows:
        get = row.get if isinstance(row, dict) else lambda key: getattr(row, key, None)
        commitment = float(get("commitment_amount") or 0)
        utilized = float(get("utilized_amount") or 0)
        if commitment <= 0:
            continue
        percent = utilized / commitment * 100
        currency = get("currency") or "unknown"
        month = get("invoice_month") or "current"
        findings.append({"finding_key": f"gcp:cud-utilization-legacy:{project_id}:{month}:{currency}",
            "provider": "gcp", "resource_id": f"{project_id}/commitments/legacy-spend-based/{month}",
            "resource_name": "Google Cloud legacy spend-based CUD",
            "resource_type": "CommitmentUtilization",
            "reason": f"Legacy spend-based CUD utilization is {percent:.1f}% for the current month.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"commitment_type": "LegacySpendBasedCUD",
                "commitment_amount": round(commitment, 6), "utilized_amount": round(utilized, 6),
                "utilization_percent": round(percent, 2), "currency": currency,
                "invoice_month": month, "utilization_basis": "utilized commitment / total commitment",
                "billing_export_table": export_table}, "scope": {"project_id": project_id}})
    return findings


def find_commitment_coverage(rows, project_id, export_table):
    findings = []
    for row in rows:
        currency = row.get("currency") if isinstance(row, dict) else row.currency
        total = float((row.get("total_cost") if isinstance(row, dict) else row.total_cost) or 0)
        covered = float((row.get("covered_cost") if isinstance(row, dict) else row.covered_cost) or 0)
        percent = covered / total * 100 if total > 0 else 0
        findings.append({"finding_key": f"gcp:commitment-coverage:{project_id}:{currency or 'unknown'}",
            "provider": "gcp", "resource_id": f"{project_id}/commitment-coverage",
            "resource_name": "GCP committed-use discounted spend", "resource_type": "CommitmentCoverage",
            "reason": f"{percent:.1f}% of current-month billed cost used a non-default consumption model.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"total_cost": round(total, 2), "covered_cost": round(covered, 2),
                "covered_spend_percent": round(percent, 2), "currency": currency,
                "period": "current calendar month", "coverage_basis": "non-default consumption model",
                "billing_export_table": export_table}, "scope": {"project_id": project_id}})
    return findings


def build_cost_anomaly_query(export_table):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_-]+", export_table):
        raise ValueError("GOOGLE_BILLING_EXPORT_TABLE must be project.dataset.table without SQL quoting.")
    return "".join(["SELECT DATE(usage_start_time) AS usage_date, COALESCE(service.description, 'Unknown') AS service_name, currency, ",
        "SUM(cost + IFNULL((SELECT SUM(credit.amount) FROM UNNEST(credits) AS credit), 0)) AS total_cost FROM ",
        chr(96), export_table, chr(96), " WHERE project.id = @project_id ",
        "AND DATE(usage_start_time) >= DATE_SUB(CURRENT_DATE(), INTERVAL 35 DAY) ",
        "AND DATE(usage_start_time) < CURRENT_DATE() GROUP BY usage_date, service_name, currency"])


def find_cost_anomalies(rows, project_id, export_table, today=None, minimum_impact=10.0):
    today = today or datetime.now(timezone.utc).date()
    daily = {}
    for row in rows:
        get = row.get if isinstance(row, dict) else lambda key: getattr(row, key)
        raw = get("usage_date")
        day = raw.date() if hasattr(raw, "date") else raw
        if isinstance(day, str):
            day = datetime.strptime(day[:10], "%Y-%m-%d").date()
        key = (str(get("service_name") or "Unknown"), str(get("currency") or "unknown"), day)
        daily[key] = daily.get(key, 0.0) + float(get("total_cost") or 0)
    latest = today - timedelta(days=1)
    findings = []
    for service, currency in {(a, b) for a, b, _ in daily}:
        dates = [latest - timedelta(days=7 * week) for week in range(1, 5)]
        current = daily.get((service, currency, latest), 0.0)
        baseline = sum(daily.get((service, currency, day), 0.0) for day in dates) / 4
        impact = current - baseline
        if impact <= minimum_impact or (baseline > 0 and current < baseline * 2):
            continue
        findings.append({"finding_key": f"gcp:cost-anomaly:{project_id}:{latest}:{service}:{currency}",
            "provider": "gcp", "resource_id": f"{project_id}/cost-anomalies/{latest}/{service}",
            "resource_name": service, "resource_type": "Cost_Anomaly",
            "reason": f"Completed-day cost {current:.2f} {currency} exceeded twice its four-week same-weekday baseline {baseline:.2f} {currency}.",
            "location": None, "estimated_monthly_savings": round(impact, 2),
            "evidence": {"daily_cost": round(current, 2), "baseline_cost": round(baseline, 2),
                "impact": round(impact, 2), "currency": currency, "analysis_date": latest.isoformat(),
                "source": "Google Cloud Billing export daily cost query", "billing_export_table": export_table},
            "scope": {"project_id": project_id}})
    return findings



def cost_forecast_period(today=None, horizon_days=None):
    today = today or datetime.now(timezone.utc).date()
    start = today.replace(day=1)
    if horizon_days is None:
        end = today.replace(day=calendar.monthrange(today.year, today.month)[1])
    else:
        horizon_days = int(horizon_days)
        if not 1 <= horizon_days <= 365:
            raise ValueError("COST_FORECAST_HORIZON_DAYS must be between 1 and 365.")
        end = today + timedelta(days=horizon_days)
    return start, end

def find_monthly_cost_forecasts(rows, project_id, export_table, today=None, horizon_days=None):
    today = today or datetime.now(timezone.utc).date()
    elapsed = today.day - 1
    if elapsed < 1: return []
    _, period_end = cost_forecast_period(today, horizon_days)
    period_days = (period_end - today.replace(day=1)).days + 1
    days = calendar.monthrange(today.year, today.month)[1]
    findings = []
    for row in rows:
        currency = row.get("currency") if isinstance(row, dict) else row.currency
        cost = row.get("actual_cost") if isinstance(row, dict) else row.actual_cost
        actual = float(cost or 0)
        daily_run_rate = actual / elapsed
        projected = daily_run_rate * period_days
        period_start = today.replace(day=1).isoformat()
        findings.append({"finding_key": f"gcp:cost-forecast:{project_id}:{today:%Y-%m}:{currency or "unknown"}", "provider": "gcp", "resource_id": f"{project_id}/forecast/{today:%Y-%m}", "resource_name": "Google Cloud run-rate forecast", "resource_type": "CostForecast", "reason": "Estimated cost through the configured period end extrapolated from completed days.", "location": None, "estimated_monthly_savings": None, "evidence": {"actual_cost_to_date": round(actual, 2), "forecast_cost": round(projected - actual, 2), "projected_month_total": round(daily_run_rate * days, 2), "projected_period_total": round(projected, 2), "currency": currency, "period_start": period_start, "period_end": period_end.isoformat(), "source": "Google Cloud Billing export", "forecast_basis": "linear_run_rate", "completed_days_observed": elapsed, "days_in_month": days, "forecast_period_days": period_days, "actuals_through": today.replace(day=today.day - 1).isoformat(), "billing_export_table": export_table}, "scope": {"project_id": project_id}})
    return findings

def find_service_costs(rows: Iterable[Any], project_id: str, export_table: str,
                       period_label: str = "previous calendar month") -> list[dict[str, Any]]:
    findings = []
    for row in rows:
        service = row.get("service_name") if isinstance(row, dict) else row.service_name
        currency = row.get("currency") if isinstance(row, dict) else row.currency
        cost = row.get("total_cost") if isinstance(row, dict) else row.total_cost
        service = service or "Unknown"
        resource_id = f"{project_id}/services/{service}"
        findings.append({"finding_key": f"gcp:service-cost:{project_id}:{service}:{currency or 'unknown'}",
            "provider": "gcp", "resource_id": resource_id, "resource_name": str(service),
            "resource_type": "ServiceCost", "reason": f"Actual Google Cloud cost by service for the {period_label}.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"cost": float(cost or 0), "currency": currency,
                         "period": period_label, "billing_export_table": export_table},
            "scope": {"project_id": project_id}})
    return findings



def find_billing_account_service_costs(rows: Iterable[Any], billing_account_id: str,
                                       export_table: str) -> list[dict[str, Any]]:
    findings = []
    account_scope = f"billingAccounts/{billing_account_id}"
    for row in rows:
        service = row.get("service_name") if isinstance(row, dict) else row.service_name
        currency = row.get("currency") if isinstance(row, dict) else row.currency
        cost = row.get("total_cost") if isinstance(row, dict) else row.total_cost
        service = service or "Unknown"
        findings.append({"finding_key": f"gcp:billing-account-service-cost:{billing_account_id}:{service}:{currency or 'unknown'}",
            "provider": "gcp", "resource_id": f"{account_scope}/services/{service}",
            "resource_name": str(service), "resource_type": "BillingAccountServiceCost",
            "reason": "Actual Google Cloud cost by service for the previous calendar month.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"cost": float(cost or 0), "currency": currency,
                "period": "previous calendar month", "billing_export_table": export_table},
            "scope": {"billing_account": account_scope}})
    return findings


def find_budgets(budgets: Iterable[Any], project_id: str) -> list[dict[str, Any]]:
    findings = []
    for budget in budgets:
        budget_filter = getattr(budget, "budget_filter", None)
        projects = list(getattr(budget_filter, "projects", None) or [])
        if projects and f"projects/{project_id}" not in projects and project_id not in projects:
            continue
        amount = getattr(budget, "amount", None)
        money = getattr(amount, "specified_amount", None) or getattr(amount, "last_period_amount", None)
        amount_value = None
        if money is not None:
            amount_value = float(getattr(money, "units", 0) or 0) + float(getattr(money, "nanos", 0) or 0) / 1_000_000_000
        threshold_rules = []
        for rule in (getattr(budget, "threshold_rules", None) or []):
            threshold = getattr(rule, "threshold_percent", None)
            if threshold is None:
                continue
            basis = getattr(rule, "spend_basis", None)
            if basis is None:
                basis = "CURRENT_SPEND"
            elif isinstance(basis, int):
                basis = {0: "CURRENT_SPEND", 1: "CURRENT_SPEND", 2: "FORECASTED_SPEND"}.get(basis, str(basis))
            else:
                basis = getattr(basis, "name", str(basis)).split(".")[-1]
            threshold_rules.append({"threshold_percent": round(float(threshold) * 100, 2), "spend_basis": basis})
        thresholds = sorted(rule["threshold_percent"] for rule in threshold_rules)
        forecast_thresholds = sorted(rule["threshold_percent"] for rule in threshold_rules
                                     if rule["spend_basis"] == "FORECASTED_SPEND")
        credit_treatment = getattr(budget_filter, "credit_types_treatment", None)
        if isinstance(credit_treatment, int):
            credit_treatment = {0: "CREDIT_TYPES_TREATMENT_UNSPECIFIED", 1: "INCLUDE_ALL_CREDITS",
                                2: "EXCLUDE_ALL_CREDITS", 3: "INCLUDE_SPECIFIED_CREDITS"}.get(credit_treatment, str(credit_treatment))
        elif credit_treatment is not None:
            credit_treatment = getattr(credit_treatment, "name", str(credit_treatment)).split(".")[-1]
        calendar_period = getattr(budget_filter, "calendar_period", None)
        if isinstance(calendar_period, int):
            calendar_period = {0: "CALENDAR_PERIOD_UNSPECIFIED", 1: "MONTH", 2: "QUARTER", 3: "YEAR"}.get(calendar_period, str(calendar_period))
        elif calendar_period is not None:
            calendar_period = getattr(calendar_period, "name", str(calendar_period)).split(".")[-1]
        custom_period = getattr(budget_filter, "custom_period", None)
        start_date = getattr(custom_period, "start_date", None)
        end_date = getattr(custom_period, "end_date", None)
        def format_date(value):
            if value is None:
                return None
            year, month, day = (getattr(value, part, None) for part in ("year", "month", "day"))
            return f"{int(year):04d}-{int(month):02d}-{int(day):02d}" if year is not None and month is not None and day is not None else str(value)
        budget_id = getattr(budget, "name", None) or getattr(budget, "display_name", None) or "unknown"
        billing_account = budget_id.split("/budgets/")[0] if "/budgets/" in budget_id else None
        findings.append({"finding_key": f"gcp:budget:{budget_id}", "provider": "gcp",
            "resource_id": budget_id, "resource_name": getattr(budget, "display_name", None) or budget_id,
            "resource_type": "CostBudget", "reason": "Configured Google Cloud billing budget and alert thresholds.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"budget_amount": amount_value,
                "amount_currency": getattr(money, "currency_code", None) if money else None,
                "amount_basis": "specified" if getattr(amount, "specified_amount", None) else "last_period" if money else None,
                "calendar_period": calendar_period,
                "custom_period_start": format_date(start_date), "custom_period_end": format_date(end_date),
                "projects": projects,
                "labels": list(getattr(budget_filter, "labels", None) or []),
                "resource_ancestors": list(getattr(budget_filter, "resource_ancestors", None) or []),
                "services": list(getattr(budget_filter, "services", None) or []),
                "credit_types_treatment": credit_treatment,
                "credit_types": list(getattr(budget_filter, "credit_types", None) or []),
                "subaccounts": list(getattr(budget_filter, "subaccounts", None) or []),
                "alert_thresholds_percent": sorted(thresholds), "threshold_rules": threshold_rules,
                "forecasted_spend_thresholds_percent": forecast_thresholds,
                "billing_account": billing_account},
            "scope": {"billing_account": billing_account}})
    return findings


def find_idle_pubsub_resources(topics, subscriptions, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    def total(metric_type, label, resource_name):
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':f'metric.type = "{metric_type}" AND resource.labels.{label} = "{resource_name}"','interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_SUM','cross_series_reducer':'REDUCE_SUM','group_by_fields':[f'resource.labels.{label}']},'view':2})
        values=[int(point.value.int64_value) for ts in series for point in (getattr(ts,'points',None) or []) if getattr(getattr(point,'value',None),'int64_value',None) is not None]
        return sum(values) if len(values)>=lookback_days else None
    findings=[]
    for topic in topics:
        name=str(getattr(topic,'name','') or '')
        if not name: continue
        resource=name.rsplit('/',1)[-1]; sent=total('pubsub.googleapis.com/topic/send_request_count','topic_id',resource)
        if sent == 0:
            findings.append({'finding_key':f'gcp:idle-pubsub-topic:{name}','provider':'gcp','resource_id':name,'resource_name':resource,'resource_type':'PubSubTopic','reason':f'Cloud Monitoring reported no publish requests for {lookback_days} days; review whether this topic is still needed.','location':None,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'publish_requests':0},'scope':{'project_id':project_id}})
    for subscription in subscriptions:
        name=str(getattr(subscription,'name','') or '')
        if not name: continue
        resource=name.rsplit('/',1)[-1]
        sent=total('pubsub.googleapis.com/subscription/sent_message_count','subscription_id',resource)
        acked=total('pubsub.googleapis.com/subscription/ack_message_count','subscription_id',resource)
        if sent == 0 and acked == 0:
            findings.append({'finding_key':f'gcp:idle-pubsub-subscription:{name}','provider':'gcp','resource_id':name,'resource_name':resource,'resource_type':'PubSubSubscription','reason':f'Cloud Monitoring reported no deliveries or acknowledgements for {lookback_days} days; review whether this subscription is still needed.','location':None,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'messages_sent':0,'messages_acknowledged':0},'scope':{'project_id':project_id}})
    return findings




def find_unused_secrets(secrets, access_entries, project_id, lookback_days=90, now=None):
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=lookback_days)
    latest = {}
    prefix = f"projects/{project_id}/secrets/"
    for entry in access_entries:
        payload = getattr(entry, "payload", None) or {}
        proto = payload.get("protoPayload", {}) if isinstance(payload, dict) else {}
        resource = str(proto.get("resourceName", "") or "")
        name = resource.split("/versions/", 1)[0]
        timestamp = getattr(entry, "timestamp", None)
        if isinstance(timestamp, str):
            try: timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError: continue
        if timestamp and timestamp.tzinfo is None: timestamp = timestamp.replace(tzinfo=timezone.utc)
        if name.startswith(prefix) and timestamp and (name not in latest or timestamp > latest[name]): latest[name] = timestamp
    findings = []
    for secret in secrets:
        name = str(getattr(secret, "name", "") or "")
        if name.startswith(prefix) and (name not in latest or latest[name] < cutoff):
            findings.append({"finding_key": f"gcp:unused-secret:{name}", "provider": "gcp",
                "resource_id": name, "resource_name": name.rsplit("/", 1)[-1],
                "resource_type": "SecretManagerSecret",
                "reason": f"No AccessSecretVersion audit event was found in the last {lookback_days} days; review whether this secret is still needed.",
                "location": None, "estimated_monthly_savings": None,
                "evidence": {"lookback_days": lookback_days, "audit_event": "AccessSecretVersion",
                    "audit_logs_required": "Secret Manager Data Access logs must be enabled and retained."},
                "scope": {"project_id": project_id}})
    return findings


def find_idle_cloud_sql_instances(instances, monitoring_client, project_id, lookback_days=30, now=None):
    now = now or datetime.now(timezone.utc)
    end_time = now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    end = int(end_time.timestamp())
    start = end - lookback_days * 86400
    findings = []
    for instance in instances:
        name = str(getattr(instance, "name", "") or "")
        version = str(getattr(instance, "database_version", "") or "").upper()
        state = str(getattr(instance, "state", "") or "").upper()
        if not name or state not in {"", "RUNNABLE"}:
            continue
        if version.startswith("POSTGRES"):
            metric = "cloudsql.googleapis.com/database/postgresql/num_backends"
        elif version.startswith(("MYSQL", "SQLSERVER")):
            metric = "cloudsql.googleapis.com/database/network/connections"
        else:
            continue
        database_id = f"{project_id}:{name}"
        query = f'metric.type = "{metric}" AND resource.labels.database_id = "{database_id}"'
        series = monitoring_client.list_time_series(request={
            "name": f"projects/{project_id}", "filter": query,
            "interval": {"start_time": {"seconds": start}, "end_time": {"seconds": end}},
            "view": 2,
            "aggregation": {"alignment_period": {"seconds": 86400}, "per_series_aligner": "ALIGN_MEAN"},
        })
        values = []
        for time_series in series:
            for point in (getattr(time_series, "points", None) or []):
                value = getattr(point, "value", None)
                if value:
                    integer = getattr(value, "int64_value", None)
                    decimal = getattr(value, "double_value", None)
                    number = integer if integer not in (None, 0) else decimal
                    if number is not None:
                        values.append(float(number))
        if len(values) < lookback_days or any(value != 0 for value in values[-lookback_days:]):
            continue
        resource_id = f"projects/{project_id}/instances/{name}"
        findings.append({"finding_key": f"gcp:idle-cloud-sql:{resource_id}", "provider": "gcp",
            "resource_id": resource_id, "resource_name": name, "resource_type": "CloudSqlInstance",
            "reason": f"Cloud Monitoring reported zero daily average connections for {lookback_days} days; review whether this instance is still needed.",
            "location": getattr(instance, "region", None), "estimated_monthly_savings": None,
            "evidence": {"metric": metric, "lookback_days": lookback_days,
                "daily_average_connections": 0, "datapoints": len(values), "database_version": version},
            "scope": {"project_id": project_id}})
    return findings


def find_low_cpu_instances(instance_pages, monitoring_client, project_id, lookback_days=7, threshold_percent=5, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    findings=[]
    for page in instance_pages:
        for scope, scoped in (getattr(page,'items',{}) or {}).items():
            if not scope.startswith('zones/'): continue
            zone=scope.removeprefix('zones/')
            for instance in (getattr(scoped,'instances',None) or []):
                name=str(getattr(instance,'name','') or ''); iid=str(getattr(instance,'id','') or '')
                if not name or not iid: continue
                query=f'metric.type = "compute.googleapis.com/instance/cpu/utilization" AND resource.labels.instance_id = "{iid}" AND resource.labels.zone = "{zone}"'
                series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'view':2,'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_MEAN'}})
                values=[]
                for ts in series:
                    for point in (getattr(ts,'points',None) or []):
                        value=getattr(point,'value',None); number=getattr(value,'double_value',None) if value else None
                        if number is not None: values.append(float(number))
                average=sum(values)/len(values) if values else None
                if len(values)>=lookback_days and average is not None and average<threshold_percent/100:
                    rid=getattr(instance,'self_link',None) or f'projects/{project_id}/{scope}/instances/{name}'
                    findings.append({'finding_key':f'gcp:idle-vm:{rid}','provider':'gcp','resource_id':rid,'resource_name':name,'resource_type':'ComputeInstance','reason':f'Cloud Monitoring reported average CPU below {threshold_percent}% over {lookback_days} days.','location':zone,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'average_cpu_percent':average*100,'datapoints':len(values)},'scope':{'project_id':project_id}})
    return findings


def find_idle_redis_instances(instances, monitoring_client, project_id, lookback_days=7, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    findings=[]
    for instance in instances:
        name=str(getattr(instance,'name','') or '')
        if not name: continue
        instance_id=name.rsplit('/',1)[-1]
        query=f'resource.type = "redis_instance" AND metric.type = "redis.googleapis.com/clients/connected" AND resource.labels.instance_id = "{instance_id}"'
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'view':2,'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':11}})
        values=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None)
                number=getattr(value,'int64_value',None) if value else None
                if number is None and value: number=getattr(value,'double_value',None)
                if number is not None: values.append(float(number))
        if len(values)>=lookback_days and all(value<1 for value in values):
            findings.append({'finding_key':f'gcp:idle-memorystore-redis:{name}','provider':'gcp','resource_id':name,'resource_name':instance_id,'resource_type':'MemorystoreRedis','reason':f'Cloud Monitoring reported fewer than one connected client for {lookback_days} days; review whether this cache is still needed.','location':name.split('/locations/')[-1].split('/instances/')[0] if '/locations/' in name else None,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'redis.googleapis.com/clients/connected','average_connected_clients':max(values),'datapoints':len(values)},'scope':{'project_id':project_id}})
    return findings



def find_idle_redis_clusters(clusters, monitoring_client, project_id, lookback_days=7, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    findings=[]
    for cluster in clusters:
        name=str(getattr(cluster,'name','') or '')
        if not name: continue
        parts=name.split('/')
        if len(parts)<6 or parts[0]!='projects' or parts[2]!='locations' or parts[4]!='clusters': continue
        cluster_id=parts[5]; location=parts[3]
        query=(f'resource.type = "redis.googleapis.com/Cluster" AND resource.labels.resource_container = "{project_id}" AND resource.labels.location = "{location}" AND resource.labels.cluster_id = "{cluster_id}" AND metric.type = "redis.googleapis.com/cluster/clients/maximum_connected_clients"')
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'view':2,'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':11}})
        values=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None)
                number=getattr(value,'int64_value',None) if value else None
                if number is not None: values.append(float(number))
        if len(values)>=lookback_days and all(value<1 for value in values):
            findings.append({'finding_key':f'gcp:idle-memorystore-redis-cluster:{name}','provider':'gcp','resource_id':name,'resource_name':cluster_id,'resource_type':'MemorystoreRedisCluster','reason':f'Cloud Monitoring reported fewer than one maximum connected client for {lookback_days} days; review whether this cluster is still needed.','location':location,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'redis.googleapis.com/cluster/clients/maximum_connected_clients','maximum_connected_clients':max(values),'datapoints':len(values)},'scope':{'project_id':project_id}})
    return findings


def find_idle_firestore_databases(databases, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    metrics=['firestore.googleapis.com/document/read_ops_count','firestore.googleapis.com/document/write_ops_count','firestore.googleapis.com/document/delete_ops_count']
    findings=[]
    for database in databases:
        name=str(getattr(database,'name','') or '')
        if not name: continue
        parts=name.split('/')
        if len(parts)<4 or parts[0]!='projects' or parts[2]!='databases': continue
        database_id=parts[3]; values_by_metric={}
        for metric_type in metrics:
            query=(f'resource.type = "firestore.googleapis.com/Database" AND resource.labels.resource_container = "{project_id}" AND resource.labels.database_id = "{database_id}" AND metric.type = "{metric_type}"')
            series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'view':2,'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_SUM','cross_series_reducer':'REDUCE_SUM','group_by_fields':['resource.labels.resource_container','resource.labels.database_id']}})
            values=[]
            for ts in series:
                for point in (getattr(ts,'points',None) or []):
                    value=getattr(point,'value',None)
                    number=getattr(value,'int64_value',None) if value else None
                    if number is not None: values.append(int(number))
            values_by_metric[metric_type]=values
        if all(len(values)>=lookback_days for values in values_by_metric.values()) and all(value==0 for values in values_by_metric.values() for value in values):
            findings.append({'finding_key':f'gcp:idle-firestore:{name}','provider':'gcp','resource_id':name,'resource_name':database_id,'resource_type':'FirestoreDatabase','reason':f'Cloud Monitoring reported zero document reads, writes, and deletes for {lookback_days} days; review whether this database is still needed.','location':getattr(database,'location_id',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metrics':metrics,'read_ops':0,'write_ops':0,'delete_ops':0},'scope':{'project_id':project_id}})
    return findings




def find_idle_bigtable_tables(tables, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    metric_type='bigtable.googleapis.com/server/request_count'
    findings=[]
    for table in tables:
        name=str(getattr(table,'name','') or '')
        parts=name.split('/')
        if len(parts)<6 or parts[0]!='projects' or parts[2]!='instances' or parts[4]!='tables': continue
        instance_id,table_id=parts[3],parts[5]
        query=(f'resource.type = "bigtable_table" AND resource.labels.project_id = "{project_id}" AND resource.labels.instance = "{instance_id}" AND resource.labels.table = "{table_id}" AND metric.type = "{metric_type}"')
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_SUM','cross_series_reducer':'REDUCE_SUM','group_by_fields':['resource.labels.project_id','resource.labels.instance','resource.labels.table']},'view':2})
        values=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None)
                number=getattr(value,'int64_value',None) if value else None
                if number is not None: values.append(int(number))
        if len(values)>=lookback_days and all(value==0 for value in values):
            findings.append({'finding_key':f'gcp:idle-bigtable:{name}','provider':'gcp','resource_id':name,'resource_name':table_id,'resource_type':'BigtableTable','reason':f'Cloud Monitoring reported zero daily table requests for {lookback_days} days; review whether this table is still needed.','location':None,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':metric_type,'datapoints':len(values),'request_count':0},'scope':{'project_id':project_id}})
    return findings


def find_idle_spanner_databases(databases, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    metric_type='spanner.googleapis.com/api/request_count'
    findings=[]
    for database in databases:
        name=str(getattr(database,'name','') or '')
        parts=name.split('/')
        if len(parts)<6 or parts[0]!='projects' or parts[2]!='instances' or parts[4]!='databases': continue
        instance_id,database_id=parts[3],parts[5]
        query=(f'resource.type = "spanner_instance" AND resource.labels.project_id = "{project_id}" AND resource.labels.instance_id = "{instance_id}" AND metric.labels.database = "{database_id}" AND metric.type = "{metric_type}"')
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_MAX'},'view':2})
        values=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None)
                number=getattr(value,'double_value',None) if value else None
                if number is None and value: number=getattr(value,'int64_value',None)
                if number is not None: values.append(float(number))
        if len(values)>=lookback_days and all(value==0 for value in values):
            findings.append({'finding_key':f'gcp:idle-spanner:{name}','provider':'gcp','resource_id':name,'resource_name':database_id,'resource_type':'SpannerDatabase','reason':f'Cloud Monitoring reported zero daily maximum API request rate for {lookback_days} days; review whether this database is still needed.','location':getattr(database,'location_id',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':metric_type,'datapoints':len(values),'request_rate':0},'scope':{'project_id':project_id}})
    return findings


def find_idle_alloydb_instances(instances, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    metric_type='alloydb.googleapis.com/instance/postgres/total_connections'
    findings=[]
    for instance in instances:
        name=str(getattr(instance,'name','') or '')
        if not name: continue
        parts=name.split('/')
        if len(parts)<8 or parts[0]!='projects' or parts[2]!='locations' or parts[4]!='clusters' or parts[6]!='instances': continue
        location,cluster_id,instance_id=parts[3],parts[5],parts[7]
        query=(f'resource.type = "alloydb.googleapis.com/Instance" AND resource.labels.resource_container = "{project_id}" AND resource.labels.location = "{location}" AND resource.labels.cluster_id = "{cluster_id}" AND resource.labels.instance_id = "{instance_id}" AND metric.type = "{metric_type}"')
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_MAX'},'view':2})
        values=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None)
                number=getattr(value,'int64_value',None) if value else None
                if number is not None: values.append(int(number))
        if len(values)>=lookback_days and all(value==0 for value in values):
            findings.append({'finding_key':f'gcp:idle-alloydb:{name}','provider':'gcp','resource_id':name,'resource_name':instance_id,'resource_type':'AlloyDBInstance','reason':f'Cloud Monitoring reported zero active and idle connections for {lookback_days} days; review whether this instance is still needed.','location':location,'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':metric_type,'datapoints':len(values),'total_connections':0},'scope':{'project_id':project_id}})
    return findings


def find_idle_network_resources(forwarding_rules, routers, monitoring_client, project_id, lookback_days=7, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400
    findings=[]
    def values(metric_type, extra_filter):
        query=f'metric.type = "{metric_type}" AND {extra_filter}'
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':query,'interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'view':2,'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':14}})
        return [int(point.value.int64_value) for ts in series for point in (getattr(ts,'points',None) or []) if getattr(getattr(point,'value',None),'int64_value',None) is not None]
    for rule in forwarding_rules:
        name=str(getattr(rule,'name','') or ''); rid=str(getattr(rule,'id','') or '')
        if not name or not rid: continue
        points=values('loadbalancing.googleapis.com/application_lb/request_count',f'resource.type = "gce_forwarding_rule" AND resource.labels.forwarding_rule_id = "{rid}"')
        if len(points)>=lookback_days and all(v==0 for v in points):
            resource=getattr(rule,'self_link',None) or name
            findings.append({'finding_key':f'gcp:idle-load-balancer:{resource}','provider':'gcp','resource_id':resource,'resource_name':name,'resource_type':'LoadBalancer','reason':f'Cloud Monitoring reported zero Application Load Balancer requests for {lookback_days} days.','location':getattr(rule,'region',None) or 'global','estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'request_count':0,'datapoints':len(points)},'scope':{'project_id':project_id}})
    for router in routers:
        router_id=str(getattr(router,'id','') or ''); router_name=str(getattr(router,'name','') or '')
        if not router_id or not router_name: continue
        for nat in (getattr(router,'nats',None) or []):
            nat_name=str(getattr(nat,'name','') or '')
            if not nat_name: continue
            filt=f'metric.labels.router_id = "{router_id}" AND metric.labels.nat_gateway_name = "{nat_name}"'
            sent=values('compute.googleapis.com/nat/sent_bytes_count',filt); received=values('compute.googleapis.com/nat/received_bytes_count',filt)
            if len(sent)>=lookback_days and len(received)>=lookback_days and sum(sent)==0 and sum(received)==0:
                resource=getattr(router,'self_link',None) or router_name
                findings.append({'finding_key':f'gcp:idle-nat:{resource}:{nat_name}','provider':'gcp','resource_id':resource,'resource_name':nat_name,'resource_type':'NatGateway','reason':f'Cloud Monitoring reported zero sent and received NAT bytes for {lookback_days} days.','location':getattr(router,'region',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'sent_bytes':0,'received_bytes':0},'scope':{'project_id':project_id}})
    return findings


def find_empty_buckets(buckets, project_id):
    findings=[]
    for bucket in buckets:
        if next(iter(bucket.list_blobs(max_results=1)),None) is not None:
            continue
        name=getattr(bucket,'name','unknown')
        findings.append({'finding_key':f'gcp:empty-bucket:{name}','provider':'gcp','resource_id':f'{project_id}/buckets/{name}','resource_name':name,'resource_type':'StorageBucket','reason':'Cloud Storage bucket contains no objects; review whether it is still needed.','location':getattr(bucket,'location',None),'estimated_monthly_savings':None,'evidence':{'object_count_at_least':0},'scope':{'project_id':project_id}})
    return findings


def find_inactive_functions(functions, monitoring_client, project_id, lookback_days=30, now=None):
    now=now or datetime.now(timezone.utc); end=int(now.timestamp())-300; start=end-lookback_days*86400; out=[]
    for fn in functions:
        name=str(getattr(fn,'name','') or '')
        if not name: continue
        fname=name.rsplit('/',1)[-1]
        series=monitoring_client.list_time_series(request={'name':f'projects/{project_id}','filter':f'resource.type = "cloud_function" AND resource.labels.project_id = "{project_id}" AND resource.labels.function_name = "{fname}" AND metric.type = "cloudfunctions.googleapis.com/function/execution_count"','interval':{'start_time':{'seconds':start},'end_time':{'seconds':end}},'aggregation':{'alignment_period':{'seconds':86400},'per_series_aligner':'ALIGN_SUM','cross_series_reducer':'REDUCE_SUM','group_by_fields':['resource.labels.project_id','resource.labels.function_name','resource.labels.region']},'view':2})
        vals=[]
        for ts in series:
            for point in (getattr(ts,'points',None) or []):
                value=getattr(point,'value',None); n=getattr(value,'int64_value',None) if value else None
                if n is not None: vals.append(int(n))
        if len(vals)>=lookback_days and all(v==0 for v in vals):
            out.append({'finding_key':f'gcp:inactive-function:{name}','provider':'gcp','resource_id':name,'resource_name':fname,'resource_type':'CloudFunction','reason':f'Cloud Monitoring reported zero function executions for {lookback_days} days.','location':name.split('/locations/')[-1].split('/')[0] if '/locations/' in name else None,'estimated_monthly_savings':None,'evidence':{'metric':'cloudfunctions.googleapis.com/function/execution_count','lookback_days':lookback_days,'datapoints':len(vals),'execution_count':0},'scope':{'project_id':project_id}})
    return out


def run_scan(project_id: str | None = None, *, disk_client: Any = None, address_client: Any = None,
             snapshot_client: Any = None, instance_client: Any = None, recommender_client: Any = None,
             region_client: Any = None, commitments_client: Any = None,
             storage_client: Any = None, bigquery_client: Any = None,
             global_forwarding_rules_client: Any = None, forwarding_rules_client: Any = None, router_client: Any = None, redis_client: Any = None, redis_cluster_client: Any = None, firestore_client: Any = None,
             billing_client: Any = None, budget_client: Any = None, function_client: Any = None, monitoring_client: Any = None, publisher_client: Any = None, subscriber_client: Any = None,
             billing_export_table: str | None = None, secret_client: Any = None, logging_client: Any = None, cloud_sql_client: Any = None, alloydb_client: Any = None, spanner_instance_client: Any = None, spanner_database_client: Any = None, bigtable_instance_client: Any = None, bigtable_table_client: Any = None) -> list[dict[str, Any]]:
    """Run read-only checks for one Google Cloud project."""
    project_id = (project_id or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT") or "").strip()
    if not project_id:
        raise ValueError("Set GOOGLE_CLOUD_PROJECT or pass --project.")
    if disk_client is None or address_client is None:
        from google.cloud import compute_v1
        disk_client = disk_client or compute_v1.DisksClient()
        address_client = address_client or compute_v1.AddressesClient()
        global_forwarding_rules_client = global_forwarding_rules_client or compute_v1.GlobalForwardingRulesClient()
        forwarding_rules_client = forwarding_rules_client or compute_v1.ForwardingRulesClient()
        router_client = router_client or compute_v1.RoutersClient()
        from google.cloud import redis_v1
        from google.cloud import sqladmin_v1beta4
        cloud_sql_client = cloud_sql_client or sqladmin_v1beta4.SqlInstancesServiceClient()
        redis_client = redis_client or redis_v1.CloudRedisClient()
        from google.cloud.redis_cluster_v1 import CloudRedisClusterClient
        redis_cluster_client = redis_cluster_client or CloudRedisClusterClient()
        from google.cloud.firestore_admin_v1 import FirestoreAdminClient
        firestore_client = firestore_client or FirestoreAdminClient()
        from google.cloud.alloydb_v1 import AlloyDBAdminClient
        alloydb_client = alloydb_client or AlloyDBAdminClient()
        from google.cloud.spanner_admin_instance_v1 import InstanceAdminClient
        from google.cloud.spanner_admin_database_v1 import DatabaseAdminClient
        spanner_instance_client = spanner_instance_client or InstanceAdminClient()
        spanner_database_client = spanner_database_client or DatabaseAdminClient()
        from google.cloud.bigtable_admin_v2 import BigtableInstanceAdminClient, BigtableTableAdminClient
        bigtable_instance_client = bigtable_instance_client or BigtableInstanceAdminClient()
        bigtable_table_client = bigtable_table_client or BigtableTableAdminClient()
        snapshot_client = snapshot_client or compute_v1.SnapshotsClient()
        instance_client = instance_client or compute_v1.InstancesClient()
        region_client = region_client or compute_v1.RegionsClient()
        commitments_client = commitments_client or compute_v1.RegionCommitmentsClient()
        from google.cloud import recommender_v1
        recommender_client = recommender_client or recommender_v1.RecommenderClient()
        from google.cloud import storage
        storage_client = storage_client or storage.Client(project=project_id)
        from google.cloud import bigquery
        bigquery_client = bigquery_client or bigquery.Client(project=project_id)
        from google.cloud import billing_v1
        from google.cloud.billing import budgets_v1
        billing_client = billing_client or billing_v1.CloudBillingClient()
        budget_client = budget_client or budgets_v1.BudgetServiceClient()
        from google.cloud import functions_v2, monitoring_v3
        function_client = function_client or functions_v2.FunctionServiceClient()
        monitoring_client = monitoring_client or monitoring_v3.MetricServiceClient()
        from google.cloud import pubsub_v1
        publisher_client = publisher_client or pubsub_v1.PublisherClient()
        subscriber_client = subscriber_client or pubsub_v1.SubscriberClient()
        if os.getenv("GCP_SECRET_ACCESS_LOGS_CONFIRMED", "").lower() == "true":
            from google.cloud import secretmanager, logging as cloud_logging
            secret_client = secret_client or secretmanager.SecretManagerServiceClient()
            logging_client = logging_client or cloud_logging.Client(project=project_id)
    errors = []
    findings = []
    if os.getenv("GCP_SECRET_ACCESS_LOGS_CONFIRMED", "").lower() == "true" and secret_client is not None and logging_client is not None:
        def query_unused_secrets():
            days = max(1, int(os.getenv("SECRET_ACCESS_LOOKBACK_DAYS", "90")))
            start = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            entries = logging_client.list_entries(
                filter_=f'protoPayload.methodName="google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion" AND timestamp >= "{start}"',
                page_size=1000,
            )
            secrets = secret_client.list_secrets(request={"parent": f"projects/{project_id}"})
            return find_unused_secrets(secrets, entries, project_id, days)
        _collect(findings, errors, "Secret Manager access audit logs", query_unused_secrets)
    try:
        disk_pages = list(disk_client.aggregated_list(project=project_id))
        findings.extend(find_unattached_disks(disk_pages))
    except Exception as exc:
        disk_pages = []
        errors.append(f"Persistent disks: {exc}")
    _collect(findings, errors, "External addresses",
             lambda: find_unused_external_addresses(address_client.aggregated_list(project=project_id)))
    if snapshot_client is not None:
        try:
            snapshots = list(snapshot_client.list(project=project_id))
            findings.extend(find_orphaned_snapshots(snapshots, disk_pages))
            findings.extend(find_stale_snapshots(snapshots, older_than_days=int(os.getenv("SNAPSHOT_STALE_DAYS", "90"))))
        except Exception as exc:
            errors.append(f"Disk snapshots: {exc}")
    if instance_client is not None and monitoring_client is not None:
        def query_low_cpu_instances():
            days=max(1,int(os.getenv("VM_CPU_LOOKBACK_DAYS","7")))
            return find_low_cpu_instances(list(instance_client.aggregated_list(project=project_id)),monitoring_client,project_id,days,float(os.getenv("VM_LOW_CPU_THRESHOLD_PERCENT","5")))
        _collect(findings,errors,"Compute Engine VM CPU metrics",query_low_cpu_instances)
    if cloud_sql_client is not None and monitoring_client is not None:
        def query_idle_cloud_sql_instances():
            days = max(1, int(os.getenv("DATABASE_INACTIVITY_DAYS", "30")))
            instances = cloud_sql_client.list(request={"project": project_id})
            return find_idle_cloud_sql_instances(instances, monitoring_client, project_id, days)
        _collect(findings, errors, "Cloud SQL activity metrics", query_idle_cloud_sql_instances)
    if recommender_client is not None and instance_client is not None:
        try:
            instance_pages = list(instance_client.aggregated_list(project=project_id))
        except Exception as exc:
            instance_pages = []
            errors.append(f"Compute instances: {exc}")
        zones = sorted({scope.removeprefix("zones/") for page in instance_pages
                        for scope in (getattr(page, "items", {}) or {}) if scope.startswith("zones/")})
        zones += sorted({scope.removeprefix("zones/") for page in disk_pages
                         for scope in (getattr(page, "items", {}) or {}) if scope.startswith("zones/") and scope.removeprefix("zones/") not in zones})
        try:
            regions = sorted({getattr(region, "name", "") for region in region_client.list(project=project_id) if getattr(region, "name", "")}) if region_client is not None else []
        except Exception as exc:
            regions = []
            errors.append(f"Compute regions: {exc}")
        try:
            bucket_locations = sorted({str(getattr(bucket, "location", "global") or "global").lower()
                                       for bucket in storage_client.list_buckets(project=project_id)}) if storage_client is not None else []
        except Exception as exc:
            bucket_locations = []
            errors.append(f"Cloud Storage buckets: {exc}")
        try:
            bigquery_locations = sorted({str(getattr(dataset, "location", "") or "").lower()
                                         for dataset in bigquery_client.list_datasets(project=project_id)
                                         if getattr(dataset, "location", None)}) if bigquery_client is not None else []
        except Exception as exc:
            bigquery_locations = []
            errors.append(f"BigQuery datasets: {exc}")
        scopes = {
            "google.compute.instance.IdleResourceRecommender": zones,
            "google.compute.instance.MachineTypeRecommender": zones,
            "google.compute.instanceGroupManager.MachineTypeRecommender": zones,
            "google.compute.disk.IdleResourceRecommender": sorted(set(zones + regions)),
            "google.compute.address.IdleResourceRecommender": sorted(set(regions + ["global"])),
            "google.compute.image.IdleResourceRecommender": ["global"],
            "google.compute.IdleResourceRecommender": zones,
            "google.compute.commitment.UsageCommitmentRecommender": regions,
            "google.cloudsql.instance.IdleRecommender": regions,
            "google.cloudsql.instance.OverprovisionedRecommender": regions,
            "google.run.service.CostRecommender": regions,
            "google.container.DiagnosisRecommender": sorted(set(zones + regions)),
            "google.storage.bucket.SoftDeleteRecommender": bucket_locations,
            "google.bigquery.table.PartitionClusterRecommender": bigquery_locations,
            "google.bigquery.capacityCommitments.Recommender": bigquery_locations,
        }
        for recommender_id, locations in scopes.items():
            for location in locations:
                parent = f"projects/{project_id}/locations/{location}/recommenders/{recommender_id}"
                _collect(findings, errors, f"{recommender_id} ({location})",
                         lambda: find_cost_recommendations(
                             recommender_client.list_recommendations(parent=parent), location))
        if commitments_client is not None:
            for region in regions:
                _collect(findings, errors, f"Compute resource commitments ({region})",
                    lambda region=region: find_resource_commitments(
                        commitments_client.list(project=project_id, region=region), project_id, region))
    if billing_client is not None and budget_client is not None:
        def load_budgets():
            info = billing_client.get_project_billing_info(name=f"projects/{project_id}")
            billing_account = getattr(info, "billing_account_name", None)
            if not getattr(info, "billing_enabled", False) or not billing_account:
                return []
            return find_budgets(budget_client.list_budgets(parent=billing_account), project_id)
        _collect(findings, errors, "Cloud Billing budgets", load_budgets)
    if publisher_client is not None and subscriber_client is not None and monitoring_client is not None:
        def query_idle_pubsub():
            days=max(1,int(os.getenv("MESSAGE_INACTIVITY_DAYS","30")))
            parent=f"projects/{project_id}"
            topics=publisher_client.list_topics(request={"project":parent})
            subscriptions=subscriber_client.list_subscriptions(request={"project":parent})
            return find_idle_pubsub_resources(topics,subscriptions,monitoring_client,project_id,days)
        _collect(findings,errors,"Cloud Pub/Sub activity metrics",query_idle_pubsub)
    if redis_client is not None and monitoring_client is not None:
        def query_idle_redis_instances():
            days=max(1,int(os.getenv("CACHE_INACTIVITY_DAYS","7")))
            return find_idle_redis_instances(redis_client.list_instances(parent=f"projects/{project_id}/locations/-"),monitoring_client,project_id,days)
        _collect(findings,errors,"Memorystore Redis activity metrics",query_idle_redis_instances)
    if redis_cluster_client is not None and monitoring_client is not None:
        def query_idle_redis_clusters():
            days=max(1,int(os.getenv("CACHE_INACTIVITY_DAYS","7")))
            clusters=redis_cluster_client.list_clusters(parent=f"projects/{project_id}/locations/-")
            return find_idle_redis_clusters(clusters,monitoring_client,project_id,days)
        _collect(findings,errors,"Memorystore Redis Cluster activity metrics",query_idle_redis_clusters)
    if firestore_client is not None and monitoring_client is not None:
        def query_idle_firestore_databases():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            databases=firestore_client.list_databases(request={"parent":f"projects/{project_id}"})
            return find_idle_firestore_databases(databases,monitoring_client,project_id,days)
        _collect(findings,errors,"Firestore database activity metrics",query_idle_firestore_databases)
    if bigtable_instance_client is not None and bigtable_table_client is not None and monitoring_client is not None:
        def query_idle_bigtable_tables():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            response=bigtable_instance_client.list_instances(parent=f"projects/{project_id}")
            instances=getattr(response,"instances",None) or []
            tables=[table for instance in instances for table in bigtable_table_client.list_tables(parent=instance.name)]
            return find_idle_bigtable_tables(tables,monitoring_client,project_id,days)
        _collect(findings,errors,"Bigtable table activity metrics",query_idle_bigtable_tables)
    if spanner_instance_client is not None and spanner_database_client is not None and monitoring_client is not None:
        def query_idle_spanner_databases():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            instances=spanner_instance_client.list_instances(parent=f"projects/{project_id}")
            databases=[database for instance in instances for database in spanner_database_client.list_databases(parent=instance.name)]
            return find_idle_spanner_databases(databases,monitoring_client,project_id,days)
        _collect(findings,errors,"Cloud Spanner database activity metrics",query_idle_spanner_databases)
    if alloydb_client is not None and monitoring_client is not None:
        def query_idle_alloydb_instances():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            instances=alloydb_client.list_instances(parent=f"projects/{project_id}/locations/-/clusters/-")
            return find_idle_alloydb_instances(instances,monitoring_client,project_id,days)
        _collect(findings,errors,"AlloyDB instance activity metrics",query_idle_alloydb_instances)
    if monitoring_client is not None and global_forwarding_rules_client is not None and forwarding_rules_client is not None and router_client is not None:
        def query_idle_network_resources():
            days=max(1,int(os.getenv("NETWORK_INACTIVITY_DAYS","7")))
            rules=list(global_forwarding_rules_client.list(project=project_id))
            for page in forwarding_rules_client.aggregated_list(project=project_id):
                for scope in (getattr(page,"items",{}) or {}).values():
                    rules.extend(getattr(scope,"forwarding_rules",None) or [])
            routers=[router for page in router_client.aggregated_list(project=project_id)
                     for scope in (getattr(page,"items",{}) or {}).values()
                     for router in (getattr(scope,"routers",None) or [])]
            return find_idle_network_resources(rules,routers,monitoring_client,project_id,days)
        _collect(findings,errors,"Cloud Load Balancing and Cloud NAT metrics",query_idle_network_resources)
    if storage_client is not None:
        _collect(findings, errors, "Cloud Storage empty buckets", lambda: find_empty_buckets(storage_client.list_buckets(project=project_id), project_id))
    if function_client is not None and monitoring_client is not None:
        def query_inactive_functions():
            days=max(1,int(os.getenv("FUNCTION_INACTIVITY_DAYS","30")))
            fns=function_client.list_functions(parent=f"projects/{project_id}/locations/-")
            return find_inactive_functions(fns,monitoring_client,project_id,days)
        _collect(findings,errors,"Cloud Function execution metrics",query_inactive_functions)
    try:
        export_table = resolve_billing_export_table(project_id, billing_export_table)
    except ValueError as exc:
        export_table = ""
        errors.append(f"Cloud Billing export costs: {exc}")
    if export_table:
        def query_service_costs():
            from google.cloud import bigquery
            table = bigquery_client.get_table(export_table)
            sql = build_service_cost_query(export_table)
            config = bigquery.QueryJobConfig(
                query_parameters=[bigquery.ScalarQueryParameter("project_id", "STRING", project_id)],
                maximum_bytes_billed=10_000_000_000)
            job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
            return find_service_costs(job.result(), project_id, export_table)
        if bigquery_client is None:
            errors.append("Cloud Billing export costs: BigQuery client is unavailable.")
        else:
            _collect(findings, errors, "Cloud Billing export costs", query_service_costs)
            errors.extend(enrich_project_budget_actual_spend(findings, project_id, export_table, bigquery_client))
            def query_monthly_forecast():
                if datetime.now(timezone.utc).day < 2: return []
                from google.cloud import bigquery
                table = bigquery_client.get_table(export_table)
                sql = build_monthly_forecast_query(export_table)
                config = bigquery.QueryJobConfig(query_parameters=[bigquery.ScalarQueryParameter("project_id", "STRING", project_id)], maximum_bytes_billed=10_000_000_000)
                job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                configured_horizon = os.getenv("COST_FORECAST_HORIZON_DAYS", "").strip()
                return find_monthly_cost_forecasts(job.result(), project_id, export_table,
                    horizon_days=int(configured_horizon) if configured_horizon else None)
            _collect(findings, errors, "Cloud Billing monthly run-rate forecast", query_monthly_forecast)
            def query_cost_anomalies():
                from google.cloud import bigquery
                table = bigquery_client.get_table(export_table)
                sql = build_cost_anomaly_query(export_table)
                config = bigquery.QueryJobConfig(query_parameters=[bigquery.ScalarQueryParameter("project_id", "STRING", project_id)], maximum_bytes_billed=10_000_000_000)
                job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                return find_cost_anomalies(job.result(), project_id, export_table)
            _collect(findings, errors, "Cloud Billing cost anomalies", query_cost_anomalies)
            def query_commitment_coverage():
                from google.cloud import bigquery
                table = bigquery_client.get_table(export_table)
                sql = build_commitment_coverage_query(export_table)
                config = bigquery.QueryJobConfig(query_parameters=[bigquery.ScalarQueryParameter("project_id", "STRING", project_id)], maximum_bytes_billed=10_000_000_000)
                job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                return find_commitment_coverage(job.result(), project_id, export_table)
            _collect(findings, errors, "Cloud Billing commitment coverage", query_commitment_coverage)
            fee_sku_ids = [value.strip() for value in os.getenv("GOOGLE_CUD_FEE_SKU_IDS", "").split(",") if value.strip()]
            if fee_sku_ids:
                def query_cud_utilization():
                    from google.cloud import bigquery
                    table = bigquery_client.get_table(export_table)
                    sql = build_cud_utilization_query(export_table)
                    config = bigquery.QueryJobConfig(
                        query_parameters=[
                            bigquery.ScalarQueryParameter("project_id", "STRING", project_id),
                            bigquery.ArrayQueryParameter("fee_sku_ids", "STRING", fee_sku_ids)],
                        maximum_bytes_billed=10_000_000_000)
                    job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                    return find_cud_utilization(job.result(), project_id, export_table)
                _collect(findings, errors, "Cloud Billing CUD utilization", query_cud_utilization)
            legacy_fee_regex = os.getenv("GOOGLE_CUD_LEGACY_FEE_REGEX", "").strip()
            legacy_credit_regex = os.getenv("GOOGLE_CUD_LEGACY_CREDIT_REGEX", "").strip()
            if legacy_fee_regex and legacy_credit_regex:
                def query_legacy_cud_utilization():
                    from google.cloud import bigquery
                    table = bigquery_client.get_table(export_table)
                    sql = build_legacy_cud_utilization_query(export_table)
                    config = bigquery.QueryJobConfig(query_parameters=[
                        bigquery.ScalarQueryParameter("project_id", "STRING", project_id),
                        bigquery.ScalarQueryParameter("fee_regex", "STRING", legacy_fee_regex),
                        bigquery.ScalarQueryParameter("credit_regex", "STRING", legacy_credit_regex),
                        bigquery.ScalarQueryParameter("credit_type", "STRING",
                            os.getenv("GOOGLE_CUD_LEGACY_CREDIT_TYPE", "COMMITTED_USAGE_DISCOUNT_DOLLAR_BASE"))],
                        maximum_bytes_billed=10_000_000_000)
                    job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                    return find_legacy_cud_utilization(job.result(), project_id, export_table)
                _collect(findings, errors, "Cloud Billing legacy CUD utilization", query_legacy_cud_utilization)
    if any(f.get("resource_type") in ("PersistentDisk", "DiskSnapshot") for f in findings):
        try:
            resource_export_table = resolve_resource_billing_export_table(project_id)
        except ValueError as exc:
            resource_export_table = ""
            errors.append(f"Cloud Billing detailed resource costs: {exc}")
        if resource_export_table:
            if bigquery_client is None:
                errors.append("Cloud Billing detailed resource costs: BigQuery client is unavailable.")
            else:
                def query_resource_costs():
                    from google.cloud import bigquery
                    table = bigquery_client.get_table(resource_export_table)
                    sql = build_resource_cost_query(resource_export_table)
                    config = bigquery.QueryJobConfig(
                        query_parameters=[bigquery.ScalarQueryParameter("project_id", "STRING", project_id)],
                        maximum_bytes_billed=10_000_000_000)
                    job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                    apply_resource_cost_estimates(findings, job.result(), resource_export_table)
                    return []
                _collect(findings, errors, "Cloud Billing detailed resource costs", query_resource_costs)
    scanned_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding["scanned_at"] = scanned_at
        finding.setdefault("scope", {"project_id": project_id})
    return ScanFindings(findings, errors=errors)


def run_scans(project_ids: str | None = None, *, billing_client: Any = None,
              bigquery_client: Any = None) -> list[dict[str, Any]]:
    """Run read-only scans for comma-separated Google Cloud projects."""
    raw = project_ids or os.getenv("GOOGLE_CLOUD_PROJECTS") or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT", "")
    ids = list(dict.fromkeys(value.strip() for value in raw.split(",") if value.strip()))
    if not ids:
        raise ValueError("Set GOOGLE_CLOUD_PROJECT or GOOGLE_CLOUD_PROJECTS, or pass --project/--projects.")
    findings = []
    errors = []
    account_tables = resolve_billing_account_export_tables()
    if account_tables and billing_client is None:
        try:
            from google.cloud import billing_v1
            billing_client = billing_v1.CloudBillingClient()
        except Exception as exc:
            errors.append(f"Billing account export setup: {exc}")
    for project_id in ids:
        try:
            result = run_scan(project_id, **({"billing_client": billing_client} if billing_client is not None else {}))
        except Exception as exc:
            errors.append(f"{project_id}: {exc}")
            continue
        findings.extend(result)
        errors.extend(f"{project_id}: {error}" for error in getattr(result, "errors", []))
    if account_tables and billing_client is not None:
        linked_accounts = {}
        for project_id in ids:
            try:
                info = billing_client.get_project_billing_info(name=f"projects/{project_id}")
                account_name = str(getattr(info, "billing_account_name", "") or "")
                account_id = account_name.rsplit("/", 1)[-1]
                if account_id in account_tables:
                    linked_accounts[account_id] = account_tables[account_id]
            except Exception as exc:
                errors.append(f"{project_id}: billing account export lookup: {exc}")
        if linked_accounts:
            try:
                from google.cloud import bigquery
                bigquery_client = bigquery_client or bigquery.Client(project=ids[0])
                for account_id, export_table in linked_accounts.items():
                    try:
                        table = bigquery_client.get_table(export_table)
                        sql = build_billing_account_service_cost_query(export_table)
                        config = bigquery.QueryJobConfig(query_parameters=[
                            bigquery.ScalarQueryParameter("billing_account_id", "STRING", account_id)],
                            maximum_bytes_billed=10_000_000_000)
                        job = bigquery_client.query(sql, job_config=config, location=getattr(table, "location", None))
                        findings.extend(find_billing_account_service_costs(job.result(), account_id, export_table))
                    except Exception as exc:
                        errors.append(f"billing account {account_id}: service cost query: {exc}")
            except Exception as exc:
                errors.append(f"Billing account service cost setup: {exc}")
    unique_findings = []
    seen_budgets = set()
    for finding in findings:
        key = finding.get("finding_key")
        if finding.get("resource_type") == "CostBudget":
            if key in seen_budgets:
                continue
            seen_budgets.add(key)
        unique_findings.append(finding)
    return ScanFindings(unique_findings, errors=errors)
