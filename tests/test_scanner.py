from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import pytest
from open_gcp_scanner import scanner, cli
from open_gcp_scanner.scanner import find_orphaned_snapshots, find_stale_snapshots, find_cost_recommendations, find_budgets, find_service_costs, resolve_billing_account_export_tables, build_billing_account_service_cost_query, find_billing_account_service_costs, build_service_cost_query, build_monthly_forecast_query, find_monthly_cost_forecasts, resolve_billing_export_table, build_cost_anomaly_query, build_cud_utilization_query, find_cud_utilization, build_legacy_cud_utilization_query, find_legacy_cud_utilization, find_resource_commitments, find_cost_anomalies, find_unattached_disks, find_unused_external_addresses, find_empty_buckets, find_inactive_functions, find_idle_pubsub_resources, find_idle_network_resources, find_idle_redis_instances, find_idle_redis_clusters, find_idle_firestore_databases, find_idle_alloydb_instances, find_idle_spanner_databases, find_idle_bigtable_tables, find_low_cpu_instances, find_unused_secrets, find_idle_cloud_sql_instances, run_scan


def page(**resources):
    return SimpleNamespace(items={"zones/us-central1-a": SimpleNamespace(**resources)})


def test_find_unattached_disks_only():
    findings = find_unattached_disks([
        page(disks=[SimpleNamespace(name="idle", self_link="disk/idle", users=[], type="pd-standard")]),
        page(disks=[SimpleNamespace(name="used", self_link="disk/used", users=["vm/1"], type="pd-ssd")]),
    ])
    assert len(findings) == 1
    assert findings[0]["resource_name"] == "idle"
    assert findings[0]["estimated_monthly_savings"] is None


def test_find_unused_external_addresses_only():
    findings = find_unused_external_addresses([page(addresses=[
        SimpleNamespace(name="free", self_link="address/free", status="RESERVED", address_type="EXTERNAL", users=[], address="203.0.113.10"),
        SimpleNamespace(name="internal", status="RESERVED", address_type="INTERNAL", users=[]),
        SimpleNamespace(name="in-use", status="IN_USE", address_type="EXTERNAL", users=["vm/1"]),
    ])])
    assert [item["resource_name"] for item in findings] == ["free"]


def test_find_orphaned_snapshots_only():
    findings = find_orphaned_snapshots(
        [SimpleNamespace(name="old", self_link="snapshot/old", source_disk="disk/deleted", storage_locations=[]),
         SimpleNamespace(name="current", self_link="snapshot/current", source_disk="disk/active")],
        [page(disks=[SimpleNamespace(self_link="disk/active")])],
    )
    assert [item["resource_name"] for item in findings] == ["old"]


def test_find_stale_snapshots_uses_age_threshold():
    now = datetime.now(timezone.utc)
    findings = find_stale_snapshots([
        SimpleNamespace(name="old", self_link="snapshot/old", creation_timestamp=(now - timedelta(days=100)).isoformat(), storage_locations=[]),
        SimpleNamespace(name="new", self_link="snapshot/new", creation_timestamp=(now - timedelta(days=20)).isoformat(), storage_locations=[]),
    ], older_than_days=90, now=now)
    assert [item["resource_name"] for item in findings] == ["old"]


def test_find_cost_recommendations_only_include_active_recommendations():
    recommendations = [
        SimpleNamespace(name="projects/p/locations/z/recommenders/google.compute.instance.IdleResourceRecommender/recommendations/idle-vm", target_resources=["//compute.googleapis.com/projects/p/zones/z/instances/vm-1"], description="Stop idle VM", recommender_subtype="IDLE_VM", state_info=SimpleNamespace(state="ACTIVE"), priority="P2", last_refresh_time=SimpleNamespace(ToJsonString=lambda: "2026-12-01T00:00:00Z"), primary_impact=SimpleNamespace(cost_projection=SimpleNamespace(cost=SimpleNamespace(units=-20, nanos=0, currency_code="USD"), cost_in_local_currency=None, duration=SimpleNamespace(seconds=2592000, nanos=0)))),
        SimpleNamespace(name="projects/p/locations/z/recommenders/r/recommendations/done", description="Already applied", recommender_subtype="IDLE_VM", state_info=SimpleNamespace(state="SUCCEEDED"), priority="P3"),
    ]
    findings = find_cost_recommendations(recommendations, "us-central1-a")
    assert len(findings) == 1
    assert findings[0]["evidence"]["last_refresh_time"] == "2026-12-01T00:00:00Z"
    assert findings[0]["resource_type"] == "google.compute.instance.IdleResourceRecommender"
    assert findings[0]["resource_id"].endswith("instances/vm-1")
    assert findings[0]["estimated_monthly_savings"] == 20


def test_resolve_billing_export_table_supports_per_project_billing_accounts(monkeypatch):
    monkeypatch.setenv("GOOGLE_BILLING_EXPORT_TABLES", "project-a=bill-a.costs.export_a;project-b=bill-b.costs.export_b")
    assert resolve_billing_export_table("project-a") == "bill-a.costs.export_a"
    assert resolve_billing_export_table("project-b") == "bill-b.costs.export_b"
    with pytest.raises(ValueError, match="not mapped"):
        resolve_billing_export_table("project-c")


def test_resolve_billing_export_table_preserves_single_table_setting(monkeypatch):
    monkeypatch.delenv("GOOGLE_BILLING_EXPORT_TABLES", raising=False)
    monkeypatch.setenv("GOOGLE_BILLING_EXPORT_TABLE", "billing.costs.export")
    assert resolve_billing_export_table("project-a") == "billing.costs.export"


def test_build_service_cost_query_validates_table_and_binds_project():
    query = build_service_cost_query("billing-project.costs.gcp_billing_export_v1_123")
    assert "billing-project.costs.gcp_billing_export_v1_123" in query
    assert "project.id = @project_id" in query
    assert "UNNEST(credits)" in query
    assert "INTERVAL 1 MONTH" in query
    assert "TIMESTAMP(DATE_TRUNC(CURRENT_DATE(), MONTH))" in query
    with pytest.raises(ValueError):
        build_service_cost_query("billing-project.costs;DROP_TABLE")



def test_monthly_forecast_query_validates_export_table():
    query = build_monthly_forecast_query("billing-project.costs.export")
    assert "project.id = @project_id" in query
    assert "TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), DAY)" in query
    with pytest.raises(ValueError):
        build_monthly_forecast_query("billing-project.costs;DROP")


def test_find_monthly_cost_forecasts_uses_completed_days_and_month_length():
    findings = find_monthly_cost_forecasts([{"currency": "USD", "actual_cost": 120}], "project-a",
        "billing-project.costs.export", today=datetime(2026, 12, 11).date())
    assert findings[0]["resource_type"] == "CostForecast"
    assert findings[0]["evidence"]["projected_month_total"] == 372
    assert findings[0]["evidence"]["projected_period_total"] == 372
    assert findings[0]["evidence"]["forecast_cost"] == 252
    assert findings[0]["evidence"]["period_start"] == "2026-12-01"
    assert findings[0]["evidence"]["period_end"] == "2026-12-31"
    assert findings[0]["evidence"]["source"] == "Google Cloud Billing export"
    assert findings[0]["evidence"]["forecast_basis"] == "linear_run_rate"
    assert findings[0]["evidence"]["completed_days_observed"] == 10
    extended = find_monthly_cost_forecasts([{"currency": "USD", "actual_cost": 120}], "project-a",
        "billing-project.costs.export", today=datetime(2026, 12, 11).date(), horizon_days=30)[0]
    assert extended["evidence"]["period_end"] == "2027-01-10"
    assert extended["evidence"]["projected_month_total"] == 372
    assert extended["evidence"]["projected_period_total"] == 492
    multi_currency = find_monthly_cost_forecasts(
        [{"currency": "USD", "actual_cost": 120}, {"currency": "EUR", "actual_cost": 20}],
        "project-a", "billing-project.costs.export", today=datetime(2026, 12, 11).date(), horizon_days=30)
    assert len(multi_currency) == 2
    assert all(finding["evidence"]["period_end"] == "2027-01-10" for finding in multi_currency)
    assert scanner.cost_forecast_period(datetime(2026, 12, 11).date(), 30)[1] == datetime(2027, 1, 10).date()
    with pytest.raises(ValueError):
        scanner.cost_forecast_period(datetime(2026, 12, 11).date(), 0)
    assert find_monthly_cost_forecasts([], "project-a", "table", today=datetime(2026, 12, 1).date()) == []

def test_cost_anomaly_query_validates_export_table():
    query = build_cost_anomaly_query("billing-project.costs.export")
    assert "usage_date" in query
    assert "project.id = @project_id" in query
    with pytest.raises(ValueError):
        build_cost_anomaly_query("billing-project.costs;DROP")


def test_find_cost_anomalies_compares_yesterday_to_prior_same_weekdays():
    days = ["2026-12-14", "2026-12-07", "2026-11-30", "2026-11-23"]
    rows = [{"usage_date": day, "service_name": "Compute", "currency": "USD", "total_cost": 20} for day in days]
    rows.append({"usage_date": "2026-12-21", "service_name": "Compute", "currency": "USD", "total_cost": 100})
    findings = find_cost_anomalies(rows, "project-a", "billing-project.costs.export", today=datetime(2026, 12, 22).date())
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "Cost_Anomaly"
    assert findings[0]["evidence"]["impact"] == 80


def test_resource_billing_export_query_and_cost_estimates():
    table = "billing-project.costs.gcp_billing_export_resource_v1_ABC-123"
    query = scanner.build_resource_cost_query(table)
    assert "resource.global_name" in query
    assert "project.id = @project_id" in query
    assert "usage_start_time" in query
    findings = [
        {"resource_type": "PersistentDisk", "resource_id": "https://www.googleapis.com/compute/v1/projects/p/zones/us-west1-a/disks/d1", "evidence": {}},
        {"resource_type": "DiskSnapshot", "resource_id": "https://www.googleapis.com/compute/v1/projects/p/global/snapshots/s1", "evidence": {}},
    ]
    rows = [{"resource_id": "//compute.googleapis.com/projects/123456789/zones/us-west1-a/disks/d1",
             "currency": "USD", "total_cost": 9.75}]
    scanner.apply_resource_cost_estimates(findings, rows, table)
    assert findings[0]["estimated_monthly_savings"] == 9.75
    assert findings[0]["evidence"]["cost_source"].startswith("GCP detailed billing export")
    assert findings[1].get("estimated_monthly_savings") is None


def test_run_scan_attaches_detailed_resource_cost_to_unattached_disk(monkeypatch):
    import sys
    from types import ModuleType
    bigquery = ModuleType("google.cloud.bigquery")
    bigquery.QueryJobConfig = lambda **kwargs: SimpleNamespace(**kwargs)
    bigquery.ScalarQueryParameter = lambda *args: SimpleNamespace(args=args)
    for name in ("google", "google.cloud"):
        package = ModuleType(name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, name, package)
    monkeypatch.setitem(sys.modules, "google.cloud.bigquery", bigquery)
    monkeypatch.setenv("GOOGLE_BILLING_RESOURCE_EXPORT_TABLES",
        "project-a=billing-project.costs.gcp_billing_export_resource_v1_ABC-123")
    disk = SimpleNamespace(name="disk-1",
        self_link="https://www.googleapis.com/compute/v1/projects/project-a/zones/us-west1-a/disks/disk-1",
        users=[], type="pd-ssd")
    page = SimpleNamespace(items={"zones/us-west1-a": SimpleNamespace(disks=[disk])})
    client = SimpleNamespace(get_table=lambda _table: SimpleNamespace(location="US"),
        query=lambda _sql, **_kwargs: SimpleNamespace(result=lambda: [{
            "resource_id": "//compute.googleapis.com/projects/123456789/zones/us-west1-a/disks/disk-1",
            "currency": "USD", "total_cost": 12.5}]))
    findings = run_scan("project-a", disk_client=SimpleNamespace(aggregated_list=lambda **_kwargs: [page]),
        address_client=SimpleNamespace(aggregated_list=lambda **_kwargs: []), bigquery_client=client)
    disk_finding = next(item for item in findings if item["resource_type"] == "PersistentDisk")
    assert disk_finding["estimated_monthly_savings"] == 12.5
    assert disk_finding["evidence"]["cost_currency"] == "USD"


def test_resolve_resource_billing_export_table_mapping(monkeypatch):
    monkeypatch.setenv("GOOGLE_BILLING_RESOURCE_EXPORT_TABLES",
        "project-a=billproj.costs.gcp_billing_export_resource_v1_ABC-123")
    assert scanner.resolve_resource_billing_export_table("project-a").endswith("gcp_billing_export_resource_v1_ABC-123")
    assert scanner.resolve_resource_billing_export_table("project-b") == ""


def test_find_service_costs_includes_currency_and_period():
    findings = find_service_costs([{"service_name": "Compute Engine", "currency": "USD", "total_cost": 72.25}],
                                  "project-a", "billing-project.costs.export")
    assert findings[0]["resource_type"] == "ServiceCost"
    assert findings[0]["evidence"]["cost"] == 72.25
    assert findings[0]["evidence"]["currency"] == "USD"
    assert findings[0]["evidence"]["period"] == "previous calendar month"
    assert findings[0]["scope"] == {"project_id": "project-a"}



def test_billing_account_export_mapping_query_and_findings():
    mapping = resolve_billing_account_export_tables("billingAccounts/ABC-123=billproj.costs.gcp_billing_export_v1_ABC-123")
    assert mapping == {"ABC-123": "billproj.costs.gcp_billing_export_v1_ABC-123"}
    query = build_billing_account_service_cost_query("billproj.costs.gcp_billing_export_v1_ABC-123")
    assert build_service_cost_query("billproj.costs.gcp_billing_export_v1_ABC-123")
    assert "billing_account_id = @billing_account_id" in query
    assert "project.id = @project_id" not in query
    findings = find_billing_account_service_costs(
        [{"service_name": "Compute Engine", "currency": "USD", "total_cost": 25.5}],
        "ABC-123", "billproj.costs.gcp_billing_export_v1_ABC-123")
    assert findings[0]["resource_type"] == "BillingAccountServiceCost"
    assert findings[0]["scope"] == {"billing_account": "billingAccounts/ABC-123"}
    assert findings[0]["evidence"]["cost"] == 25.5


def test_run_scans_aggregates_shared_billing_account_once(monkeypatch):
    import sys
    from types import ModuleType
    bigquery = ModuleType("google.cloud.bigquery")
    bigquery.QueryJobConfig = lambda **kwargs: SimpleNamespace(**kwargs)
    bigquery.ScalarQueryParameter = lambda *args: SimpleNamespace(args=args)
    for name in ("google", "google.cloud"):
        package = ModuleType(name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, name, package)
    monkeypatch.setitem(sys.modules, "google.cloud.bigquery", bigquery)
    monkeypatch.setenv("GOOGLE_BILLING_ACCOUNT_EXPORT_TABLES", "ABC=billproj.costs.export")
    monkeypatch.setattr(scanner, "run_scan", lambda project_id, **kwargs: [])
    class Billing:
        def get_project_billing_info(self, name):
            assert name in ("projects/p1", "projects/p2")
            return SimpleNamespace(billing_account_name="billingAccounts/ABC")
    class BigQuery:
        queries = []
        def get_table(self, table):
            assert table == "billproj.costs.export"
            return SimpleNamespace(location="US")
        def query(self, sql, **kwargs):
            self.queries.append((sql, kwargs))
            return SimpleNamespace(result=lambda: [{"service_name": "Compute Engine", "currency": "USD", "total_cost": 40}])
    bq = BigQuery()
    findings = scanner.run_scans("p1,p2", billing_client=Billing(), bigquery_client=bq)
    account_costs = [item for item in findings if item["resource_type"] == "BillingAccountServiceCost"]
    assert len(account_costs) == 1
    assert len(bq.queries) == 1


def test_find_budgets_preserves_scope_filters_and_thresholds():
    budget = SimpleNamespace(name="billingAccounts/ABC/budgets/monthly", display_name="monthly",
        budget_filter=SimpleNamespace(projects=["projects/test-project"], services=["services/compute.googleapis.com"],
                                      calendar_period=1),
        amount=SimpleNamespace(specified_amount=SimpleNamespace(units=250, nanos=500000000, currency_code="USD")),
        threshold_rules=[SimpleNamespace(threshold_percent=0.9), SimpleNamespace(threshold_percent=0.5)])
    finding = find_budgets([budget], "test-project")[0]
    assert finding["resource_type"] == "CostBudget"
    assert finding["evidence"]["budget_amount"] == 250.5
    assert finding["evidence"]["calendar_period"] == "MONTH"
    assert finding["evidence"]["alert_thresholds_percent"] == [50.0, 90.0]
    assert finding["evidence"]["threshold_rules"][0]["spend_basis"] == "CURRENT_SPEND"
    assert finding["scope"] == {"billing_account": "billingAccounts/ABC"}
    assert find_budgets([budget], "other-project") == []


def test_find_budgets_preserves_custom_period_and_forecast_threshold_basis():
    budget = SimpleNamespace(name="billingAccounts/ABC/budgets/custom", display_name="custom",
        budget_filter=SimpleNamespace(projects=["projects/test-project"], services=["services/a"],
            resource_ancestors=["folders/42"], calendar_period=None,
            custom_period=SimpleNamespace(start_date=SimpleNamespace(year=2026, month=1, day=15),
                                          end_date=SimpleNamespace(year=2026, month=6, day=30)),
            credit_types_treatment=3, credit_types=["SUSTAINED_USAGE_DISCOUNT"]),
        amount=SimpleNamespace(specified_amount=SimpleNamespace(units=400, nanos=0, currency_code="USD")),
        threshold_rules=[SimpleNamespace(threshold_percent=0.8, spend_basis=1),
                         SimpleNamespace(threshold_percent=1.0, spend_basis=2)])
    finding = find_budgets([budget], "test-project")[0]
    evidence = finding["evidence"]
    assert evidence["custom_period_start"] == "2026-01-15"
    assert evidence["custom_period_end"] == "2026-06-30"
    assert evidence["resource_ancestors"] == ["folders/42"]
    assert evidence["credit_types_treatment"] == "INCLUDE_SPECIFIED_CREDITS"
    assert evidence["forecasted_spend_thresholds_percent"] == [100.0]
    assert evidence["threshold_rules"][0]["spend_basis"] == "CURRENT_SPEND"



def test_budget_actual_spend_query_applies_credit_and_service_filters():
    sql=scanner.build_budget_actual_spend_query("bill.costs.export","INCLUDE_SPECIFIED_CREDITS")
    assert "credit.type IN UNNEST(@credit_types)" in sql
    assert "service.id IN UNNEST(@service_ids)" in sql
    assert "DATE(usage_start_time) BETWEEN @start_date AND @end_date" in sql
    assert "SUM(cost)" in scanner.build_budget_actual_spend_query("bill.costs.export","EXCLUDE_ALL_CREDITS")
    with pytest.raises(ValueError):
        scanner.build_budget_actual_spend_query("bill.costs;DROP")


def test_budget_period_bounds_and_spend_projection():
    evidence={"calendar_period":"MONTH","amount_currency":"USD","budget_amount":100}
    start,end,period_end=scanner.budget_period_bounds(evidence,datetime(2026,12,28).date())
    assert start.isoformat()=="2026-12-01"
    assert end.isoformat()=="2026-12-27"
    assert period_end.isoformat()=="2026-12-31"
    finding={"evidence":dict(evidence)}
    scanner.apply_budget_actual_spend(finding,[{"currency":"USD","actual_spend":25}],
        "bill.costs.export",start,end,period_end)
    assert finding["evidence"]["actual_spend"]==25
    assert finding["evidence"]["actual_spend_percent"]==25
    assert finding["evidence"]["forecasted_spend"]==round(25/27*31,2)


def test_run_scan_lists_budgets_for_project_billing_account():
    queried = {}
    billing = SimpleNamespace(get_project_billing_info=lambda **kwargs:
        queried.update(kwargs) or SimpleNamespace(billing_enabled=True, billing_account_name="billingAccounts/ABC"))
    budget = SimpleNamespace(name="billingAccounts/ABC/budgets/monthly", display_name="monthly",
        budget_filter=SimpleNamespace(projects=[], services=[], calendar_period="MONTH"),
        amount=SimpleNamespace(specified_amount=SimpleNamespace(units=100, nanos=0, currency_code="USD")),
        threshold_rules=[])
    budgets = SimpleNamespace(list_budgets=lambda **kwargs: queried.update(kwargs) or [budget])
    findings = run_scan("test-project", disk_client=SimpleNamespace(aggregated_list=lambda **kwargs: []),
        address_client=SimpleNamespace(aggregated_list=lambda **kwargs: []),
        billing_client=billing, budget_client=budgets)
    assert queried == {"name": "projects/test-project", "parent": "billingAccounts/ABC"}
    budget_finding = next(item for item in findings if item["resource_type"] == "CostBudget")
    assert budget_finding["scope"] == {"billing_account": "billingAccounts/ABC"}



def test_run_scan_enriches_single_project_budget_from_billing_export(monkeypatch):
    import sys
    from types import ModuleType
    bigquery=ModuleType("google.cloud.bigquery")
    bigquery.QueryJobConfig=lambda **kwargs:SimpleNamespace(**kwargs)
    bigquery.ScalarQueryParameter=lambda *args:SimpleNamespace(args=args)
    bigquery.ArrayQueryParameter=lambda *args:SimpleNamespace(args=args)
    for name in ("google","google.cloud"):
        package=ModuleType(name); package.__path__=[]; monkeypatch.setitem(sys.modules,name,package)
    monkeypatch.setitem(sys.modules,"google.cloud.bigquery",bigquery)
    budget=SimpleNamespace(name="billingAccounts/ABC/budgets/project",display_name="project budget",
        budget_filter=SimpleNamespace(projects=["projects/test-project"],services=["services/svc-1"],
            resource_ancestors=[],subaccounts=[],calendar_period="MONTH",custom_period=None,
            credit_types_treatment=3,credit_types=["PROMOTION"]),
        amount=SimpleNamespace(specified_amount=SimpleNamespace(units=200,nanos=0,currency_code="USD")),
        threshold_rules=[])
    billing=SimpleNamespace(get_project_billing_info=lambda **kwargs:
        SimpleNamespace(billing_enabled=True,billing_account_name="billingAccounts/ABC"))
    budgets=SimpleNamespace(list_budgets=lambda **kwargs:[budget])
    captured=[]
    def query(sql,**kwargs):
        captured.append((sql,kwargs))
        rows=[{"currency":"USD","actual_spend":40}] if "AS actual_spend" in sql else []
        return SimpleNamespace(result=lambda:rows)
    client=SimpleNamespace(get_table=lambda name:SimpleNamespace(location="US"),query=query)
    findings=run_scan("test-project",disk_client=SimpleNamespace(aggregated_list=lambda **kwargs:[]),
        address_client=SimpleNamespace(aggregated_list=lambda **kwargs:[]),billing_client=billing,
        budget_client=budgets,bigquery_client=client,billing_export_table="bill.costs.export")
    finding=next(item for item in findings if item["resource_type"]=="CostBudget")
    assert finding["evidence"]["actual_spend"]==40
    assert finding["evidence"]["actual_spend_percent"]==20
    sql,kwargs=next(item for item in captured if "AS actual_spend" in item[0])
    assert "service.id IN UNNEST(@service_ids)" in sql
    values=[parameter.args for parameter in kwargs["job_config"].query_parameters]
    assert ("service_ids","STRING",["svc-1"]) in values
    assert ("credit_types","STRING",["PROMOTION"]) in values


def test_run_scan_queries_configured_billing_export(monkeypatch):
    import sys
    from types import ModuleType
    bigquery = ModuleType("google.cloud.bigquery")
    bigquery.QueryJobConfig = lambda **kwargs: SimpleNamespace(**kwargs)
    bigquery.ScalarQueryParameter = lambda *args: SimpleNamespace(args=args)
    bigquery.ArrayQueryParameter = lambda *args: SimpleNamespace(args=args)
    for name in ("google", "google.cloud"):
        package = ModuleType(name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, name, package)
    monkeypatch.setitem(sys.modules, "google.cloud.bigquery", bigquery)
    captured = {}
    monkeypatch.setenv("GOOGLE_CUD_FEE_SKU_IDS", "fee-sku-1")
    monkeypatch.setenv("GOOGLE_CUD_LEGACY_FEE_REGEX", "Commitment - dollar based v1: GCE")
    monkeypatch.setenv("GOOGLE_CUD_LEGACY_CREDIT_REGEX", "GCE Commitments")
    def query(sql, **kwargs):
        captured.setdefault("queries", []).append((sql, kwargs))
        if "usage_date" in sql:
            rows = []
        elif "actual_cost" in sql:
            rows = [{"currency": "USD", "actual_cost": 8}]
        elif "covered_cost" in sql:
            rows = [{"currency": "USD", "total_cost": 100, "covered_cost": 25}]
        else:
            rows = [{"service_name": "Compute Engine", "currency": "USD", "total_cost": 8}]
        return SimpleNamespace(result=lambda: rows)
    client = SimpleNamespace(get_table=lambda name: SimpleNamespace(location="US"), query=query)
    findings = run_scan("project-a", disk_client=SimpleNamespace(aggregated_list=lambda **kwargs: []),
        address_client=SimpleNamespace(aggregated_list=lambda **kwargs: []), bigquery_client=client,
        billing_export_table="billing-project.costs.gcp_billing_export_v1_123")
    assert len(captured["queries"]) == 6
    assert any("sku.id IN UNNEST(@fee_sku_ids)" in sql for sql, _ in captured["queries"])
    assert any("REGEXP_CONTAINS(sku.description, @fee_regex)" in sql for sql, _ in captured["queries"])
    assert all("project.id = @project_id" in sql for sql, _ in captured["queries"])
    assert all(kwargs["location"] == "US" for _, kwargs in captured["queries"])
    assert all(kwargs["job_config"].maximum_bytes_billed == 10_000_000_000 for _, kwargs in captured["queries"])
    assert any(item["resource_type"] == "ServiceCost" for item in findings)
    coverage = next(item for item in findings if item["resource_type"] == "CommitmentCoverage")
    assert coverage["evidence"]["covered_spend_percent"] == 25
    assert not findings.errors


def test_cud_utilization_uses_fee_offset_and_configured_skus():
    sql = build_cud_utilization_query("billing-project.costs.export")
    assert "sku.id IN UNNEST(@fee_sku_ids)" in sql
    assert "FEE_UTILIZATION_OFFSET" in sql
    row = {"currency": "USD", "subscription_instance_id": "sub",
        "service_id": "compute.googleapis.com", "commitment_cost": 100,
        "fee_utilization_offset": -72}
    finding = find_cud_utilization([row], "project-a", "billing-project.costs.export")[0]
    assert finding["resource_type"] == "CommitmentUtilization"
    assert finding["evidence"]["utilization_percent"] == 72


def test_legacy_cud_utilization_uses_google_formula():
    sql = build_legacy_cud_utilization_query("billing-project.costs.export")
    assert "usage.amount_in_pricing_units / 100" in sql
    assert "credit.amount / currency_conversion_rate" in sql
    finding = find_legacy_cud_utilization([{"currency": "USD", "invoice_month": "202612",
        "commitment_amount": 100, "utilized_amount": 75}], "project-a",
        "billing-project.costs.export")[0]
    assert finding["resource_type"] == "CommitmentUtilization"
    assert finding["evidence"]["utilization_percent"] == 75


def test_run_scan_uses_project_scoped_readers():
    disks = SimpleNamespace(aggregated_list=lambda project: [page(disks=[SimpleNamespace(name="idle", self_link="disk/idle", users=[], type="pd-balanced")])])
    addresses = SimpleNamespace(aggregated_list=lambda project: [])
    findings = run_scan("test-project", disk_client=disks, address_client=addresses)
    assert findings[0]["scope"] == {"project_id": "test-project"}
    assert findings[0]["scanned_at"]


def test_run_scan_keeps_findings_when_one_service_fails():
    disks = SimpleNamespace(aggregated_list=lambda project: [
        page(disks=[SimpleNamespace(name="idle", self_link="disk/idle", users=[], type="pd-balanced")])
    ])
    addresses = SimpleNamespace(aggregated_list=lambda project: (_ for _ in ()).throw(RuntimeError("permission denied")))
    findings = run_scan("test-project", disk_client=disks, address_client=addresses)
    assert any(item["resource_name"] == "idle" for item in findings)
    assert findings.errors == ["External addresses: permission denied"]


def test_find_resource_commitments_reports_regional_amounts():
    item = SimpleNamespace(name="res-1", status="ACTIVE", plan="TWELVE_MONTH",
        category="MICRO", start_timestamp=None, end_timestamp=None,
        resources=[SimpleNamespace(type="VCPU", amount="8", accelerator_type=None)])
    finding = find_resource_commitments([item], "project-a", "us-central1")[0]
    assert finding["resource_type"] == "ResourceCommitment"
    assert finding["evidence"]["resources"][0]["amount"] == 8
    assert finding["scope"] == {"project_id": "project-a", "region": "us-central1"}


def test_run_scan_queries_idle_recommenders_for_discovered_zones():
    disks = SimpleNamespace(aggregated_list=lambda project: [page(disks=[])])
    addresses = SimpleNamespace(aggregated_list=lambda project: [])
    snapshots = SimpleNamespace(list=lambda project: [])
    instances = SimpleNamespace(aggregated_list=lambda project: [page(instances=[])])
    storage = SimpleNamespace(list_buckets=lambda project: [SimpleNamespace(location="US")])
    bigquery = SimpleNamespace(list_datasets=lambda project: [
        SimpleNamespace(location="US"), SimpleNamespace(location="europe-west2"),
        SimpleNamespace(location="US"),
    ])
    regions = SimpleNamespace(list=lambda project: [SimpleNamespace(name="us-central1")])
    queried = []
    recommender = SimpleNamespace(list_recommendations=lambda parent: queried.append(parent) or [])
    commitment_queries = []
    commitments = SimpleNamespace(list=lambda **kwargs: commitment_queries.append(kwargs) or [])
    run_scan("test-project", disk_client=disks, address_client=addresses, snapshot_client=snapshots,
             instance_client=instances, recommender_client=recommender, storage_client=storage,
             bigquery_client=bigquery, region_client=regions, commitments_client=commitments)
    assert commitment_queries == [{"project": "test-project", "region": "us-central1"}]
    assert any("google.compute.instance.IdleResourceRecommender" in parent for parent in queried)
    assert any("google.compute.instance.MachineTypeRecommender" in parent for parent in queried)
    assert any("google.compute.instanceGroupManager.MachineTypeRecommender" in parent for parent in queried)
    assert any("google.container.DiagnosisRecommender" in parent for parent in queried)
    assert any("locations/us/recommenders/google.storage.bucket.SoftDeleteRecommender" in parent for parent in queried)
    assert any("locations/us-central1/recommenders/google.cloudsql.instance.IdleRecommender" in parent for parent in queried)
    assert any("locations/us-central1/recommenders/google.run.service.CostRecommender" in parent for parent in queried)
    assert any("locations/us-central1/recommenders/google.compute.commitment.UsageCommitmentRecommender" in parent for parent in queried)
    assert any("google.compute.image.IdleResourceRecommender" in parent for parent in queried)
    assert any("locations/us/recommenders/google.bigquery.table.PartitionClusterRecommender" in parent for parent in queried)
    assert any("locations/europe-west2/recommenders/google.bigquery.table.PartitionClusterRecommender" in parent for parent in queried)
    assert len([parent for parent in queried if "google.bigquery.table.PartitionClusterRecommender" in parent]) == 2
    assert any("locations/us/recommenders/google.bigquery.capacityCommitments.Recommender" in parent for parent in queried)
    assert any("locations/europe-west2/recommenders/google.bigquery.capacityCommitments.Recommender" in parent for parent in queried)


def test_cli_reports_partial_scan_errors(monkeypatch, capsys):
    monkeypatch.setattr(scanner, "run_scans", lambda _scope: scanner.ScanFindings(
        [], errors=["one service denied access"]))
    assert cli.main(["scan", "--project", "project-test"]) == 1
    captured = capsys.readouterr()
    assert "Scan warning: one service denied access" in captured.err


def test_run_scan_collects_redis_cluster_activity():
    cluster=SimpleNamespace(name="projects/p/locations/us-central1/clusters/cache1")
    redis_cluster=SimpleNamespace(list_clusters=lambda **kwargs: [cluster])
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0)) for _ in range(7)])]
    disks=SimpleNamespace(list=lambda **kwargs: [])
    addresses=SimpleNamespace(aggregated_list=lambda **kwargs: [])
    findings=run_scan("p",disk_client=disks,address_client=addresses,
        redis_cluster_client=redis_cluster,monitoring_client=Metrics())
    assert any(item["resource_type"]=="MemorystoreRedisCluster" for item in findings)


def test_run_scan_collects_firestore_database_activity():
    database=SimpleNamespace(name="projects/p/databases/(default)",location_id="us-central")
    firestore=SimpleNamespace(list_databases=lambda **kwargs: [database])
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0)) for _ in range(30)])]
    disks=SimpleNamespace(list=lambda **kwargs: [])
    addresses=SimpleNamespace(aggregated_list=lambda **kwargs: [])
    findings=run_scan("p",disk_client=disks,address_client=addresses,
        firestore_client=firestore,monitoring_client=Metrics())
    assert any(item["resource_type"]=="FirestoreDatabase" for item in findings)


def test_find_idle_alloydb_instances_requires_zero_connection_coverage():
    instance=SimpleNamespace(name="projects/p/locations/us-central1/clusters/db1/instances/primary")
    class Metrics:
        def list_time_series(self, request):
            assert 'alloydb.googleapis.com/instance/postgres/total_connections' in request['filter']
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0)) for _ in range(30)])]
    findings=find_idle_alloydb_instances([instance],Metrics(),"p",30,datetime(2026,12,23,tzinfo=timezone.utc))
    assert len(findings)==1 and findings[0]["resource_type"]=="AlloyDBInstance"
    assert findings[0]["evidence"]["datapoints"]==30


def test_find_idle_alloydb_instances_leaves_active_or_missing_metrics_unknown():
    instances=[SimpleNamespace(name=f"projects/p/locations/us-central1/clusters/db1/instances/{item}") for item in ("active","unknown")]
    class Metrics:
        def list_time_series(self, request):
            if 'instance_id = "active"' in request['filter']:
                return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0)),SimpleNamespace(value=SimpleNamespace(int64_value=1))])]
            return []
    assert find_idle_alloydb_instances(instances,Metrics(),"p",30,datetime(2026,12,23,tzinfo=timezone.utc))==[]


def test_run_scan_collects_alloydb_activity_findings(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS","1")
    instance=SimpleNamespace(name="projects/p/locations/us-central1/clusters/db1/instances/primary")
    alloydb=SimpleNamespace(list_instances=lambda **kwargs: [instance])
    metrics=SimpleNamespace(list_time_series=lambda request: [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])])
    disks=SimpleNamespace(list=lambda **kwargs: [])
    addresses=SimpleNamespace(aggregated_list=lambda **kwargs: [])
    findings=run_scan("p",disk_client=disks,address_client=addresses,alloydb_client=alloydb,monitoring_client=metrics)
    assert any(item["resource_type"]=="AlloyDBInstance" for item in findings)



def test_find_idle_spanner_databases_requires_zero_daily_request_coverage():
    database=SimpleNamespace(name="projects/p/instances/i1/databases/db1")
    class Metrics:
        def list_time_series(self, request):
            assert 'metric.labels.database = "db1"' in request['filter']
            assert request['aggregation']['per_series_aligner']=="ALIGN_MAX"
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.0)) for _ in range(30)])]
    findings=find_idle_spanner_databases([database],Metrics(),"p",30,datetime(2026,12,23,tzinfo=timezone.utc))
    assert len(findings)==1 and findings[0]["resource_type"]=="SpannerDatabase"


def test_run_scan_collects_spanner_database_activity(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS","1")
    instance=SimpleNamespace(name="projects/p/instances/i1")
    database=SimpleNamespace(name="projects/p/instances/i1/databases/db1")
    instances=SimpleNamespace(list_instances=lambda **kwargs:[instance])
    databases=SimpleNamespace(list_databases=lambda **kwargs:[database])
    metrics=SimpleNamespace(list_time_series=lambda request:[SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.0))])])
    disks=SimpleNamespace(list=lambda **kwargs:[])
    addresses=SimpleNamespace(aggregated_list=lambda **kwargs:[])
    findings=run_scan("p",disk_client=disks,address_client=addresses,spanner_instance_client=instances,spanner_database_client=databases,monitoring_client=metrics)
    assert any(item["resource_type"]=="SpannerDatabase" for item in findings)


def test_find_idle_bigtable_tables_requires_complete_zero_request_coverage():
    table=SimpleNamespace(name="projects/p/instances/i1/tables/t1")
    class Metrics:
        def list_time_series(self, request):
            assert 'resource.labels.table = "t1"' in request['filter']
            assert request['aggregation']['cross_series_reducer']=="REDUCE_SUM"
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0)) for _ in range(30)])]
    findings=find_idle_bigtable_tables([table],Metrics(),"p",30,datetime(2026,12,23,tzinfo=timezone.utc))
    assert len(findings)==1 and findings[0]["resource_type"]=="BigtableTable"


def test_run_scan_collects_bigtable_table_activity(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS","1")
    instance=SimpleNamespace(name="projects/p/instances/i1")
    table=SimpleNamespace(name="projects/p/instances/i1/tables/t1")
    instance_client=SimpleNamespace(list_instances=lambda **kwargs:SimpleNamespace(instances=[instance]))
    table_client=SimpleNamespace(list_tables=lambda **kwargs:[table])
    metrics=SimpleNamespace(list_time_series=lambda request:[SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])])
    disks=SimpleNamespace(list=lambda **kwargs:[])
    addresses=SimpleNamespace(aggregated_list=lambda **kwargs:[])
    findings=run_scan("p",disk_client=disks,address_client=addresses,bigtable_instance_client=instance_client,bigtable_table_client=table_client,monitoring_client=metrics)
    assert any(item["resource_type"]=="BigtableTable" for item in findings)

def test_run_scan_requires_project():
    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        run_scan("")


def test_run_scans_continues_after_one_scope_fails(monkeypatch):
    scanned = []

    def fake_run_scan(scope):
        scanned.append(scope)
        if scope == "scope-a":
            raise RuntimeError("not authorized")
        return [{"scope": {"project_id": scope}}]

    monkeypatch.setattr(scanner, "run_scan", fake_run_scan)
    results = scanner.run_scans("scope-a,scope-b")
    assert scanned == ["scope-a", "scope-b"]
    assert len(results) == 1
    assert results.errors == ["scope-a: not authorized"]


def test_run_scans_runs_each_project_once(monkeypatch):
    scanned = []
    monkeypatch.setattr(scanner, "run_scan", lambda scope: scanned.append(scope) or [{"scope": {"project_id": scope}}])
    results = scanner.run_scans("project-a, project-b,project-a")
    assert scanned == ["project-a", "project-b"]
    assert len(results) == 2


def test_inactive_function_requires_returned_zero_metrics():
    fn = SimpleNamespace(name="projects/p/locations/us-central1/functions/fn")
    point = SimpleNamespace(value=SimpleNamespace(int64_value=0))
    series = [SimpleNamespace(points=[point, point])]
    monitor = SimpleNamespace(list_time_series=lambda **kwargs: series)
    findings = find_inactive_functions([fn], monitor, "p", 2)
    assert findings[0]["evidence"]["execution_count"] == 0
    empty = SimpleNamespace(list_time_series=lambda **kwargs: [])
    assert find_inactive_functions([fn], empty, "p", 2) == []
    partial = SimpleNamespace(list_time_series=lambda **kwargs: [SimpleNamespace(points=[point])])
    assert find_inactive_functions([fn], partial, "p", 2) == []


def test_empty_buckets_check_only_first_object():
    empty = SimpleNamespace(name="empty", location="US", list_blobs=lambda **kwargs: iter(()))
    used = SimpleNamespace(name="used", location="US", list_blobs=lambda **kwargs: iter([object()]))
    findings = find_empty_buckets([empty, used], "project")
    assert len(findings) == 1
    assert findings[0]["resource_name"] == "empty"


def test_idle_pubsub_requires_zero_activity_metrics():
    topic = SimpleNamespace(name="projects/p/topics/t")
    subscription = SimpleNamespace(name="projects/p/subscriptions/s")
    point = SimpleNamespace(value=SimpleNamespace(int64_value=0))
    monitor = SimpleNamespace(list_time_series=lambda **kwargs: [SimpleNamespace(points=[point])])
    findings = find_idle_pubsub_resources([topic], [subscription], monitor, "p", 1)
    assert {item["resource_type"] for item in findings} == {"PubSubTopic", "PubSubSubscription"}
    empty = SimpleNamespace(list_time_series=lambda **kwargs: [])
    assert find_idle_pubsub_resources([topic], [subscription], empty, "p", 1) == []
    partial = SimpleNamespace(list_time_series=lambda **kwargs: [SimpleNamespace(points=[])])
    assert find_idle_pubsub_resources([topic], [subscription], partial, "p", 2) == []


def test_idle_network_resources_require_complete_zero_metrics():
    rule = SimpleNamespace(id=123, name="lb1", self_link="projects/p/global/forwardingRules/lb1", region=None)
    router = SimpleNamespace(id=456, name="router1", self_link="projects/p/regions/us-central1/routers/router1", region="us-central1", nats=[SimpleNamespace(name="nat1")])
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            assert request["aggregation"]["per_series_aligner"] == 14
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])]
    findings = find_idle_network_resources([rule], [router], Metrics(), "p", 1, datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert {item["resource_type"] for item in findings} == {"LoadBalancer", "NatGateway"}
    assert find_idle_network_resources([rule], [router], Metrics(), "p", 7, datetime(2026, 12, 1, tzinfo=timezone.utc)) == []


def test_idle_redis_instances_require_returned_connection_metrics():
    instance = SimpleNamespace(name="projects/p/locations/us-central1/instances/cache1")
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            assert request["aggregation"]["per_series_aligner"] == 11
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])]
    findings = find_idle_redis_instances([instance], Metrics(), "p", 1, datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "MemorystoreRedis"


def test_idle_redis_clusters_require_returned_maximum_client_metrics():
    cluster=SimpleNamespace(name="projects/p/locations/us-central1/clusters/cache1")
    class Metrics:
        def list_time_series(self, request):
            assert 'resource.type = "redis.googleapis.com/Cluster"' in request["filter"]
            assert 'resource.labels.location = "us-central1"' in request["filter"]
            assert 'cluster/clients/maximum_connected_clients' in request["filter"]
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            assert request["aggregation"]["per_series_aligner"] == 11
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])]
    findings=find_idle_redis_clusters([cluster],Metrics(),"p",1,datetime(2026,12,1,tzinfo=timezone.utc))
    assert len(findings)==1
    assert findings[0]["resource_type"]=="MemorystoreRedisCluster"
    assert findings[0]["evidence"]["maximum_connected_clients"]==0


def test_idle_redis_clusters_do_not_report_missing_metrics():
    cluster=SimpleNamespace(name="projects/p/locations/us-central1/clusters/cache1")
    class Metrics:
        def list_time_series(self, request): return []
    assert find_idle_redis_clusters([cluster],Metrics(),"p",7,datetime(2026,12,1,tzinfo=timezone.utc))==[]

def test_idle_redis_clusters_do_not_report_partial_daily_coverage():
    cluster=SimpleNamespace(name="projects/p/locations/us-central1/clusters/cache1")
    class Metrics:
        def list_time_series(self, request):
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])]
    assert find_idle_redis_clusters([cluster],Metrics(),"p",7,datetime(2026,12,1,tzinfo=timezone.utc))==[]


def test_idle_firestore_databases_require_zero_read_write_delete_metrics():
    database=SimpleNamespace(name="projects/p/databases/(default)",location_id="us-central")
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            assert request["aggregation"]["per_series_aligner"] == "ALIGN_SUM"
            assert request["aggregation"]["cross_series_reducer"] == "REDUCE_SUM"
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(int64_value=0))])]
    findings=find_idle_firestore_databases([database],Metrics(),"p",1,datetime(2026,12,1,tzinfo=timezone.utc))
    assert len(findings)==1
    assert findings[0]["resource_type"]=="FirestoreDatabase"
    assert find_idle_firestore_databases([database],Metrics(),"p",30,datetime(2026,12,1,tzinfo=timezone.utc))==[]


def test_idle_firestore_databases_do_not_report_missing_metrics():
    database=SimpleNamespace(name="projects/p/databases/(default)")
    class Metrics:
        def list_time_series(self, request): return []
    assert find_idle_firestore_databases([database],Metrics(),"p",30,datetime(2026,12,1,tzinfo=timezone.utc))==[]


def test_low_cpu_instances_require_returned_metric_coverage():
    instance = SimpleNamespace(id=123, name="vm1", self_link="projects/p/zones/us-central1-a/instances/vm1")
    class Metrics:
        def list_time_series(self, request):
            assert request["aggregation"]["alignment_period"]["seconds"] == 86400
            assert request["aggregation"]["per_series_aligner"] == "ALIGN_MEAN"
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.01)) for _ in range(7)])]
    findings = find_low_cpu_instances([page(instances=[instance])], Metrics(), "p", 7, 5, datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert len(findings) == 1
    assert findings[0]["evidence"]["average_cpu_percent"] == 1
    class PartialMetrics:
        def list_time_series(self, request):
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.01))])]
    assert find_low_cpu_instances([page(instances=[instance])], PartialMetrics(), "p", 7, 5, datetime(2026, 12, 1, tzinfo=timezone.utc)) == []


def test_unused_secrets_require_confirmed_audit_log_evidence():
    now = datetime(2026, 12, 23, tzinfo=timezone.utc)
    recent = SimpleNamespace(
        payload={"protoPayload": {"resourceName": "projects/p/secrets/used/versions/2"}},
        timestamp=now - timedelta(days=10),
    )
    secrets = [
        SimpleNamespace(name="projects/p/secrets/used"),
        SimpleNamespace(name="projects/p/secrets/old"),
    ]
    findings = find_unused_secrets(secrets, [recent], "p", 90, now)
    assert [item["resource_name"] for item in findings] == ["old"]
    assert findings[0]["evidence"]["audit_event"] == "AccessSecretVersion"
    assert findings[0]["evidence"]["audit_logs_required"]


def test_idle_cloud_sql_requires_zero_connection_coverage_for_supported_engines():
    instances = [
        SimpleNamespace(name="pg1", database_version="POSTGRES_15", state="RUNNABLE", region="us-central1"),
        SimpleNamespace(name="mysql1", database_version="MYSQL_8_0", state="RUNNABLE", region="us-central1"),
    ]
    class Metrics:
        def list_time_series(self, request):
            metric = "postgresql/num_backends" if "postgresql/num_backends" in request["filter"] else "network/connections"
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.0)) for _ in range(30)])]
    findings = find_idle_cloud_sql_instances(instances, Metrics(), "p", 30, datetime(2026, 12, 23, tzinfo=timezone.utc))
    assert {item["resource_name"] for item in findings} == {"pg1", "mysql1"}
    assert {item["evidence"]["metric"].rsplit("/", 1)[-1] for item in findings} == {"num_backends", "connections"}


def test_idle_cloud_sql_keeps_missing_metrics_unknown():
    instance = SimpleNamespace(name="sql1", database_version="POSTGRES_15", state="RUNNABLE", region="us-central1")
    class Metrics:
        def list_time_series(self, request):
            return []
    assert find_idle_cloud_sql_instances([instance], Metrics(), "p", 30, datetime(2026, 12, 23, tzinfo=timezone.utc)) == []


def test_run_scan_collects_cloud_sql_activity_findings():
    instance = SimpleNamespace(name="sql1", database_version="POSTGRES_15", state="RUNNABLE", region="us-central1")
    class EmptyCompute:
        def aggregated_list(self, project):
            return []
    class Sql:
        def list(self, request):
            assert request == {"project": "p"}
            return [instance]
    class Metrics:
        def list_time_series(self, request):
            return [SimpleNamespace(points=[SimpleNamespace(value=SimpleNamespace(double_value=0.0)) for _ in range(30)])]
    findings = run_scan("p", disk_client=EmptyCompute(), address_client=EmptyCompute(),
        cloud_sql_client=Sql(), monitoring_client=Metrics())
    assert any(item["resource_type"] == "CloudSqlInstance" for item in findings)
