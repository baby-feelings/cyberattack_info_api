"""公開するルーターの一覧（登録する順）。機能を足すときは、ここに 1 行足す。"""
from fastapi import APIRouter

from app.auth.router import router as auth_router
from app.codescan.router import admin_router as codescan_admin_router
from app.codescan.router import router as codescan_router
from app.core.metrics import router as metrics_router
from app.crawler_logs.router import router as crawler_logs_router
from app.depscan.api.asset_context_router import admin_router as depscan_asset_admin_router
from app.depscan.api.asset_context_router import router as depscan_asset_router
from app.depscan.api.router import admin_router as depscan_admin_router
from app.depscan.api.router import router as depscan_router
from app.depscan.api.stats_router import router as depscan_stats_router
from app.depscan.export.sbom_router import router as depscan_sbom_router
from app.depscan.inventory.router import router as depscan_inventory_router
from app.depsops.router import admin_router as depsops_admin_router
from app.depsops.router import router as depsops_router
from app.jobs.repo_cleanup_router import admin_router as repo_cleanup_admin_router
from app.jobs.user_crawl_router import admin_router as user_crawl_admin_router
from app.kev.router import admin_router as kev_admin_router
from app.kev.router import router as kev_router
from app.mcp_server.management_router import router as mcp_management_router
from app.osv.router import admin_router as osv_admin_router
from app.osv.router import router as osv_router
from app.posture.access_probe.router import admin_router as access_probe_admin_router
from app.posture.access_probe.router import router as access_probe_router
from app.posture.audit.router import router as audit_router
from app.posture.commit_watch.router import admin_router as commit_watch_admin_router
from app.posture.external_monitor.router import admin_router as site_monitor_admin_router
from app.posture.external_monitor.router import router as site_monitor_router
from app.posture.finding_exceptions.router import admin_router as exceptions_admin_router
from app.posture.finding_exceptions.router import router as exceptions_router
from app.posture.github_alerts.router import admin_router as github_alerts_admin_router
from app.posture.github_alerts.router import router as github_alerts_router
from app.posture.image_watch.router import admin_router as image_watch_admin_router
from app.posture.image_watch.router import router as image_watch_router
from app.posture.project_sync.router import admin_router as project_sync_admin_router
from app.posture.repo_audit.router import admin_router as repo_audit_admin_router
from app.posture.repo_audit.router import router as repo_audit_router
from app.posture.sla.router import admin_router as sla_admin_router
from app.posture.sla.router import router as sla_router
from app.runtimes.router import admin_router as runtimes_admin_router
from app.runtimes.router import router as runtimes_router
from app.taxii.router import taxii_router

API_ROUTERS: tuple[APIRouter, ...] = (
    auth_router,
    mcp_management_router,
    kev_router,
    osv_router,
    crawler_logs_router,
    depscan_router,
    depscan_stats_router,
    depscan_asset_router,
    depscan_sbom_router,
    depscan_inventory_router,
    depsops_router,
    codescan_router,
    runtimes_router,
    image_watch_router,
    sla_router,
    exceptions_router,
    github_alerts_router,
    repo_audit_router,
    site_monitor_router,
    kev_admin_router,
    osv_admin_router,
    depscan_admin_router,
    depscan_asset_admin_router,
    depsops_admin_router,
    codescan_admin_router,
    runtimes_admin_router,
    image_watch_admin_router,
    sla_admin_router,
    exceptions_admin_router,
    github_alerts_admin_router,
    project_sync_admin_router,
    repo_audit_admin_router,
    site_monitor_admin_router,
    commit_watch_admin_router,
    access_probe_router,
    access_probe_admin_router,
    audit_router,
    user_crawl_admin_router,
    repo_cleanup_admin_router,
    metrics_router,
    taxii_router,
)
