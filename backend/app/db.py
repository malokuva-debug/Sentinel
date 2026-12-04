"""SQLite persistence with ordered checksum migrations and a tamper-evident audit chain.

The public API remains async; short SQLite operations run in worker threads. This
avoids a hard dependency on a third-party async SQLite driver on Kali installations.
"""
from __future__ import annotations
import asyncio, hashlib, sqlite3, json
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from .audit_chain import audit_digest
from .config import DB_PATH

_MIGRATION_LOCK=asyncio.Lock()
BASE_SCHEMA='''
CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, authorization TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, target_id INTEGER NOT NULL, status TEXT NOT NULL, modules TEXT NOT NULL, started_at TEXT DEFAULT CURRENT_TIMESTAMP, finished_at TEXT, error TEXT, FOREIGN KEY(target_id) REFERENCES targets(id));
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL, tool TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, evidence TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(scan_id) REFERENCES scans(id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, event TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS authorization_documents(id INTEGER PRIMARY KEY, filename TEXT NOT NULL, stored_path TEXT NOT NULL, sha256 TEXT NOT NULL, scope_host TEXT NOT NULL, issuer TEXT NOT NULL, engagement_ref TEXT NOT NULL, valid_until TEXT NOT NULL, uploaded_by TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', reviewer TEXT, review_notes TEXT, reviewed_at TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS wireless_assets(id INTEGER PRIMARY KEY, document_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('bluetooth','wifi')), identifier TEXT NOT NULL, operations TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','revoked')), reviewer TEXT NOT NULL, approved_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(document_id,kind,identifier), FOREIGN KEY(document_id) REFERENCES authorization_documents(id));
CREATE TABLE IF NOT EXISTS wireless_activity(id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL, action TEXT NOT NULL, operator TEXT NOT NULL, result TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(asset_id) REFERENCES wireless_assets(id));
'''
MIGRATIONS=[
 (1,'baseline_r3_schema',BASE_SCHEMA),
 (2,'query_indexes','\n        CREATE INDEX IF NOT EXISTS idx_scans_target_started ON scans(target_id, started_at DESC);\n        CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);\n        CREATE INDEX IF NOT EXISTS idx_auth_scope_status ON authorization_documents(scope_host, status, valid_until);\n        CREATE INDEX IF NOT EXISTS idx_wireless_doc_status ON wireless_assets(document_id, status);\n        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit(created_at, id);\n    '),
 (4,'r4_jobs_registry_artifacts','''
 CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('queued','running','cancelling','completed','failed','cancelled','rejected')), payload TEXT NOT NULL, result TEXT, error TEXT, error_class TEXT, progress INTEGER NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, started_at TEXT, finished_at TEXT);
 CREATE TABLE IF NOT EXISTS tool_health(id INTEGER PRIMARY KEY, tool_id TEXT NOT NULL, executable_path TEXT, installed_version TEXT, health_status TEXT NOT NULL, compatibility_status TEXT NOT NULL, checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, asset_type TEXT NOT NULL, identifier TEXT NOT NULL, display_name TEXT, source TEXT NOT NULL, scope_status TEXT NOT NULL DEFAULT 'unverified', attributes TEXT NOT NULL DEFAULT '{}', first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(asset_type,identifier));
 CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, asset_id INTEGER, scan_id TEXT, finding_id INTEGER, evidence_type TEXT NOT NULL, source_tool TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, content_sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(finding_id,evidence_type), FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE SET NULL, FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE SET NULL, FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE SET NULL);
 INSERT OR IGNORE INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) SELECT 'web',host,name,'r3_target_migration','legacy','{}' FROM targets;
 INSERT OR IGNORE INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) SELECT w.kind,w.identifier,'Approved wireless asset','r3_wireless_asset_migration',CASE WHEN w.status='approved' AND d.status='approved' AND d.valid_until>=date('now') THEN 'authorized' WHEN d.status='approved' THEN 'expired' ELSE 'revoked' END,'{}' FROM wireless_assets w JOIN authorization_documents d ON d.id=w.document_id;
 CREATE TABLE IF NOT EXISTS job_artifacts(id INTEGER PRIMARY KEY, job_id TEXT NOT NULL, name TEXT NOT NULL, media_type TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC); CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at); CREATE INDEX IF NOT EXISTS idx_tool_health_tool ON tool_health(tool_id, checked_at DESC); CREATE INDEX IF NOT EXISTS idx_job_artifacts_job ON job_artifacts(job_id); CREATE INDEX IF NOT EXISTS idx_assets_type_identifier ON assets(asset_type,identifier); CREATE INDEX IF NOT EXISTS idx_evidence_asset_created ON evidence(asset_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id); CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
 '''),
 (5,'r5_project_asset_intelligence','''
 CREATE TABLE IF NOT EXISTS assessment_projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, client TEXT NOT NULL DEFAULT '', assessment_type TEXT NOT NULL DEFAULT 'general', start_date TEXT, end_date TEXT, status TEXT NOT NULL DEFAULT 'planned' CHECK(status IN ('planned','active','paused','completed','archived')), operators TEXT NOT NULL DEFAULT '[]', authorization_document_id INTEGER NOT NULL, scope TEXT NOT NULL DEFAULT '[]', exclusions TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(authorization_document_id) REFERENCES authorization_documents(id));
 CREATE TABLE IF NOT EXISTS project_assets(project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, relationship TEXT NOT NULL DEFAULT 'in_scope', added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(project_id,asset_id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS asset_relationships(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, source_asset_id INTEGER NOT NULL, target_asset_id INTEGER NOT NULL, relation_type TEXT NOT NULL, attributes TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,source_asset_id,target_asset_id,relation_type), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(source_asset_id) REFERENCES assets(id) ON DELETE CASCADE, FOREIGN KEY(target_asset_id) REFERENCES assets(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS discovery_snapshots(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, label TEXT NOT NULL DEFAULT '', captured_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, asset_ids_json TEXT NOT NULL, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS asset_changes(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, snapshot_id INTEGER NOT NULL, change_type TEXT NOT NULL, asset_type TEXT NOT NULL, identifier TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(snapshot_id) REFERENCES discovery_snapshots(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_projects_status ON assessment_projects(status,updated_at DESC); CREATE INDEX IF NOT EXISTS idx_project_assets_asset ON project_assets(asset_id); CREATE INDEX IF NOT EXISTS idx_asset_rel_project ON asset_relationships(project_id); CREATE INDEX IF NOT EXISTS idx_asset_changes_project ON asset_changes(project_id,created_at DESC);
 '''),


 (6,'r6_vulnerability_intelligence','''
 CREATE TABLE IF NOT EXISTS r6_vulnerabilities(id INTEGER PRIMARY KEY, cve TEXT UNIQUE, cwe TEXT, cpe TEXT, cvss REAL, cvss_vector TEXT, epss REAL, kev INTEGER NOT NULL DEFAULT 0, affected_software TEXT NOT NULL DEFAULT '[]', references_json TEXT NOT NULL DEFAULT '[]', description TEXT NOT NULL DEFAULT '', source_updated_at TEXT, intelligence_updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, raw_json TEXT NOT NULL DEFAULT '{}');
 CREATE TABLE IF NOT EXISTS r6_intel_cache(cache_key TEXT PRIMARY KEY, source TEXT NOT NULL, payload TEXT NOT NULL, fetched_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'fresh', error TEXT);
 CREATE TABLE IF NOT EXISTS r6_findings(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, vulnerability_id INTEGER, dedup_key TEXT NOT NULL, title TEXT NOT NULL, service TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'unknown', status TEXT NOT NULL DEFAULT 'Discovered', cvss REAL, epss REAL, kev INTEGER NOT NULL DEFAULT 0, exposure TEXT NOT NULL DEFAULT 'unknown', asset_importance TEXT NOT NULL DEFAULT 'medium', business_impact TEXT NOT NULL DEFAULT 'medium', environmental_adjustment REAL NOT NULL DEFAULT 0, risk_score REAL NOT NULL DEFAULT 0, technical_explanation TEXT NOT NULL DEFAULT '', business_explanation TEXT NOT NULL DEFAULT '', recommended_fix TEXT NOT NULL DEFAULT '', retest_instructions TEXT NOT NULL DEFAULT '', verification_note TEXT NOT NULL DEFAULT '', chain_group TEXT, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(vulnerability_id) REFERENCES r6_vulnerabilities(id));
 CREATE TABLE IF NOT EXISTS r6_finding_evidence(id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, source_tool TEXT NOT NULL, evidence_type TEXT NOT NULL, content TEXT NOT NULL, content_sha256 TEXT NOT NULL, verified_signal INTEGER NOT NULL DEFAULT 0, observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(finding_id) REFERENCES r6_findings(id) ON DELETE CASCADE, UNIQUE(finding_id,content_sha256));
 CREATE TABLE IF NOT EXISTS r6_finding_history(id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, old_status TEXT, new_status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT 'operator', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(finding_id) REFERENCES r6_findings(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r6_local_scan_approvals(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, local_path TEXT NOT NULL, reviewer TEXT NOT NULL, authorization_document_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','revoked')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,local_path), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(authorization_document_id) REFERENCES authorization_documents(id));
 CREATE INDEX IF NOT EXISTS idx_r6_findings_project_risk ON r6_findings(project_id,risk_score DESC); CREATE INDEX IF NOT EXISTS idx_r6_findings_asset ON r6_findings(asset_id); CREATE INDEX IF NOT EXISTS idx_r6_findings_cve ON r6_vulnerabilities(cve); CREATE INDEX IF NOT EXISTS idx_r6_evidence_finding ON r6_finding_evidence(finding_id); CREATE INDEX IF NOT EXISTS idx_r6_local_approval ON r6_local_scan_approvals(project_id,asset_id,status); CREATE INDEX IF NOT EXISTS idx_r6_intel_expiry ON r6_intel_cache(expires_at);
 '''),
(7,'r7_web_api_security','''
 CREATE TABLE IF NOT EXISTS r7_http_history(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL, request_headers TEXT NOT NULL DEFAULT '{}', request_body TEXT NOT NULL DEFAULT '', status_code INTEGER, response_headers TEXT NOT NULL DEFAULT '{}', response_body TEXT NOT NULL DEFAULT '', duration_ms INTEGER, source TEXT NOT NULL DEFAULT 'proxy', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r7_sites(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, base_url TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,base_url), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r7_routes(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, site_id INTEGER, url TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET', route_type TEXT NOT NULL DEFAULT 'page', parameters_json TEXT NOT NULL DEFAULT '[]', metadata_json TEXT NOT NULL DEFAULT '{}', discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,url,method), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(site_id) REFERENCES r7_sites(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r7_api_documents(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, document_json TEXT NOT NULL, imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r7_test_identities(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, label TEXT NOT NULL, role_name TEXT NOT NULL, subject_ref TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, UNIQUE(project_id,label,role_name));
 CREATE TABLE IF NOT EXISTS r7_findings(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, fingerprint TEXT NOT NULL, title TEXT NOT NULL, check_id TEXT NOT NULL, url TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET', parameter TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info', confidence TEXT NOT NULL DEFAULT 'low', status TEXT NOT NULL DEFAULT 'Suspected', evidence_json TEXT NOT NULL DEFAULT '{}', reproduction TEXT NOT NULL DEFAULT '', remediation TEXT NOT NULL DEFAULT '', authorization_context TEXT NOT NULL DEFAULT '', r6_finding_id INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,fingerprint), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(r6_finding_id) REFERENCES r6_findings(id));
 CREATE TABLE IF NOT EXISTS r7_access_comparisons(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, route_id INTEGER NOT NULL, comparison_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(route_id) REFERENCES r7_routes(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r7_test_runs(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, test_type TEXT NOT NULL, status TEXT NOT NULL, summary_json TEXT NOT NULL DEFAULT '{}', started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, finished_at TEXT, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE INDEX IF NOT EXISTS idx_r7_history_project ON r7_http_history(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r7_routes_project ON r7_routes(project_id,asset_id); CREATE INDEX IF NOT EXISTS idx_r7_findings_project ON r7_findings(project_id,severity,status); CREATE INDEX IF NOT EXISTS idx_r7_runs_project ON r7_test_runs(project_id,started_at DESC);
 '''),
(8,'r8_network_infrastructure_security','''
 CREATE TABLE IF NOT EXISTS r8_services(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL DEFAULT 'tcp', service_name TEXT NOT NULL, category TEXT NOT NULL, state TEXT NOT NULL, tls_json TEXT NOT NULL DEFAULT '{}', evidence_json TEXT NOT NULL DEFAULT '{}', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,port,protocol), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r8_observations(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, domain TEXT NOT NULL, check_id TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info', status TEXT NOT NULL DEFAULT 'observed', title TEXT NOT NULL, evidence_json TEXT NOT NULL DEFAULT '{}', source TEXT NOT NULL DEFAULT 'SENTINEL R8', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r8_database_profiles(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, engine TEXT NOT NULL, port INTEGER NOT NULL, database_name TEXT NOT NULL DEFAULT '', authentication_mode TEXT NOT NULL DEFAULT 'not_assessed', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r8_inventory_imports(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, source TEXT NOT NULL, inventory_type TEXT NOT NULL, item_count INTEGER NOT NULL DEFAULT 0, payload_sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE INDEX IF NOT EXISTS idx_r8_services_project ON r8_services(project_id,asset_id,state,port); CREATE INDEX IF NOT EXISTS idx_r8_observations_project ON r8_observations(project_id,asset_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r8_db_profiles_project ON r8_database_profiles(project_id,asset_id);
 '''),

 (9,'r9_wireless_hardware_lab','''
 CREATE TABLE IF NOT EXISTS r9_device_permissions(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, authorization_document_id INTEGER NOT NULL, device_kind TEXT NOT NULL, exact_identifier TEXT NOT NULL, operation TEXT NOT NULL, reviewer TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','revoked')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,authorization_document_id,device_kind,exact_identifier,operation), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(authorization_document_id) REFERENCES authorization_documents(id));
 CREATE TABLE IF NOT EXISTS r9_device_activity(id INTEGER PRIMARY KEY, permission_id INTEGER, project_id INTEGER, asset_id INTEGER, device_kind TEXT NOT NULL, exact_identifier TEXT NOT NULL, operation TEXT NOT NULL, operator TEXT NOT NULL, confirmation_sha256 TEXT NOT NULL, outcome TEXT NOT NULL, evidence_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(permission_id) REFERENCES r9_device_permissions(id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id), FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r9_wifi_observations(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, bssid TEXT NOT NULL, ssid TEXT NOT NULL DEFAULT '', channel TEXT NOT NULL DEFAULT '', frequency TEXT NOT NULL DEFAULT '', signal TEXT NOT NULL DEFAULT '', security TEXT NOT NULL DEFAULT '', authentication_mode TEXT NOT NULL DEFAULT 'unknown', channel_utilization TEXT NOT NULL DEFAULT 'unknown', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r9_capture_analysis(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, filename TEXT NOT NULL, stored_path TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, frame_count INTEGER, analysis_json TEXT NOT NULL, operator TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r9_inventory(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, category TEXT NOT NULL, identifier TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}', source TEXT NOT NULL, verification TEXT NOT NULL DEFAULT 'unverified', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE INDEX IF NOT EXISTS idx_r9_permissions_asset ON r9_device_permissions(project_id,asset_id,status,operation); CREATE INDEX IF NOT EXISTS idx_r9_activity_project ON r9_device_activity(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r9_wifi_history ON r9_wifi_observations(project_id,asset_id,observed_at DESC); CREATE INDEX IF NOT EXISTS idx_r9_inventory_project ON r9_inventory(project_id,category,observed_at DESC);
 '''),


 (10,'r10_identity_directory_security','''
 CREATE TABLE IF NOT EXISTS r10_identity_principals(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, external_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, enabled INTEGER, privileged INTEGER NOT NULL DEFAULT 0, attributes_json TEXT NOT NULL DEFAULT '{}', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,provider,external_id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_identity_groups(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, external_id TEXT NOT NULL, name TEXT NOT NULL, attributes_json TEXT NOT NULL DEFAULT '{}', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,provider,external_id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_identity_resources(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, external_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, attributes_json TEXT NOT NULL DEFAULT '{}', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,provider,external_id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_identity_edges(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, source_type TEXT NOT NULL, source_id TEXT NOT NULL, relation TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, evidence_json TEXT NOT NULL DEFAULT '{}', observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,provider,source_type,source_id,relation,target_type,target_id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_identity_policies(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, policy_ref TEXT NOT NULL, policy_json TEXT NOT NULL, observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_identity_findings(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, check_id TEXT NOT NULL, subject TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Suspected', detail TEXT NOT NULL, remediation TEXT NOT NULL, verification TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,check_id,subject), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r10_remediations(id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, project_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'planned' CHECK(status IN ('planned','in_progress','implemented','verified','accepted_risk','rejected')), owner TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', verification_evidence TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(finding_id) REFERENCES r10_identity_findings(id) ON DELETE CASCADE, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r10_permissions(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, authorization_document_id INTEGER NOT NULL, provider TEXT NOT NULL, exact_identifier TEXT NOT NULL, operation TEXT NOT NULL, reviewer TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','revoked')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(project_id,asset_id,authorization_document_id,provider,exact_identifier,operation), FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(authorization_document_id) REFERENCES authorization_documents(id));
 CREATE TABLE IF NOT EXISTS r10_activity(id INTEGER PRIMARY KEY, permission_id INTEGER, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, provider TEXT NOT NULL, exact_identifier TEXT NOT NULL, operation TEXT NOT NULL, operator TEXT NOT NULL, confirmation_sha256 TEXT NOT NULL, outcome TEXT NOT NULL, evidence_sha256 TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(permission_id) REFERENCES r10_permissions(id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id), FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE INDEX IF NOT EXISTS idx_r10_principals_project ON r10_identity_principals(project_id,asset_id,provider);
 CREATE INDEX IF NOT EXISTS idx_r10_edges_project ON r10_identity_edges(project_id,asset_id);
 CREATE INDEX IF NOT EXISTS idx_r10_findings_project ON r10_identity_findings(project_id,severity,status);
 CREATE INDEX IF NOT EXISTS idx_r10_permissions_asset ON r10_permissions(project_id,asset_id,status,operation);
 '''),


 (11,'r11_controlled_validation','''
 CREATE TABLE IF NOT EXISTS r11_plans(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, test_id TEXT NOT NULL, title TEXT NOT NULL, operator TEXT NOT NULL, parameters_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','approved','running','completed','failed','cancelled','rejected')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r11_approvals(id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, authorization_document_id INTEGER NOT NULL, test_id TEXT NOT NULL, exact_target TEXT NOT NULL, operation TEXT NOT NULL, reviewer TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved','revoked')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(plan_id) REFERENCES r11_plans(id) ON DELETE CASCADE, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE, FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(authorization_document_id) REFERENCES authorization_documents(id));
 CREATE TABLE IF NOT EXISTS r11_labs(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, name TEXT NOT NULL, lab_root TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disposed')), created_by TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, disposed_at TEXT, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r11_runs(id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL, approval_id INTEGER NOT NULL, project_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, operator TEXT NOT NULL, tool TEXT NOT NULL, parameters_json TEXT NOT NULL, output_json TEXT NOT NULL, evidence_sha256 TEXT NOT NULL, status TEXT NOT NULL, cleanup_status TEXT NOT NULL DEFAULT 'not_required', started_at TEXT NOT NULL, finished_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(plan_id) REFERENCES r11_plans(id), FOREIGN KEY(approval_id) REFERENCES r11_approvals(id), FOREIGN KEY(project_id) REFERENCES assessment_projects(id), FOREIGN KEY(asset_id) REFERENCES assets(id));
 CREATE TABLE IF NOT EXISTS r11_evidence(id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, name TEXT NOT NULL, content TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(run_id) REFERENCES r11_runs(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r11_lab_artifacts(id INTEGER PRIMARY KEY, lab_id INTEGER NOT NULL, relative_path TEXT NOT NULL, sha256 TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'present' CHECK(status IN ('present','cleaned','cleanup_failed')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, cleaned_at TEXT, FOREIGN KEY(lab_id) REFERENCES r11_labs(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_r11_plans_project ON r11_plans(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r11_runs_project ON r11_runs(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r11_approvals_plan ON r11_approvals(plan_id,status);
 '''),


 (12,'r12_code_security_reverse_engineering','''
 CREATE TABLE IF NOT EXISTS r12_analyses(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, analysis_type TEXT NOT NULL, operator TEXT NOT NULL, input_name TEXT NOT NULL DEFAULT '', input_sha256 TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r12_sboms(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, name TEXT NOT NULL, sbom_json TEXT NOT NULL, sbom_sha256 TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_r12_analyses_project ON r12_analyses(project_id,analysis_type,created_at DESC);
 CREATE INDEX IF NOT EXISTS idx_r12_sboms_project ON r12_sboms(project_id,created_at DESC);
 '''),
 (13,'r13_purple_team_forensics','''
 CREATE TABLE IF NOT EXISTS r13_cases(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,title TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'open',created_by TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_evidence(id INTEGER PRIMARY KEY,case_id INTEGER NOT NULL,project_id INTEGER NOT NULL,name TEXT NOT NULL,media_type TEXT NOT NULL,source TEXT NOT NULL,acquired_at TEXT NOT NULL,operator TEXT NOT NULL,original_path TEXT NOT NULL,working_path TEXT NOT NULL,original_sha256 TEXT NOT NULL,working_sha256 TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'verified',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(case_id) REFERENCES r13_cases(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_custody(id INTEGER PRIMARY KEY,evidence_id INTEGER NOT NULL,action TEXT NOT NULL,operator TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',sha256 TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(evidence_id) REFERENCES r13_evidence(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_events(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,case_id INTEGER,source_type TEXT NOT NULL,operator TEXT NOT NULL,event_json TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(case_id) REFERENCES r13_cases(id) ON DELETE SET NULL);
 CREATE TABLE IF NOT EXISTS r13_attack_mappings(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,case_id INTEGER,technique_id TEXT NOT NULL,mapping_json TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_detection_rules(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,name TEXT NOT NULL,rule_json TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'draft',created_by TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_remediation_links(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,case_id INTEGER NOT NULL,r6_finding_id INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(case_id,r6_finding_id),FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(case_id) REFERENCES r13_cases(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r13_edr_outcomes(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,case_id INTEGER,operator TEXT NOT NULL,test_reference TEXT NOT NULL,provider TEXT NOT NULL,outcome TEXT NOT NULL CHECK(outcome IN ('detected','not_detected','partial','not_tested')),evidence TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(case_id) REFERENCES r13_cases(id) ON DELETE SET NULL);
 CREATE INDEX IF NOT EXISTS idx_r13_cases_project ON r13_cases(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r13_evidence_case ON r13_evidence(case_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r13_events_project ON r13_events(project_id,created_at DESC);
 '''),
 (14,'r14_local_ai_security_analyst','''
 CREATE TABLE IF NOT EXISTS r14_settings(id INTEGER PRIMARY KEY CHECK(id=1),model TEXT NOT NULL DEFAULT '',context_length INTEGER NOT NULL DEFAULT 8192,updated_by TEXT NOT NULL,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS r14_conversations(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,operator TEXT NOT NULL,title TEXT NOT NULL DEFAULT 'Security analysis',context_sha256 TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r14_messages(id INTEGER PRIMARY KEY,conversation_id INTEGER NOT NULL,role TEXT NOT NULL CHECK(role IN ('user','assistant')),content TEXT NOT NULL,references_json TEXT NOT NULL DEFAULT '[]',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(conversation_id) REFERENCES r14_conversations(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r14_plans(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,conversation_id INTEGER,operator TEXT NOT NULL,title TEXT NOT NULL,plan_json TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'proposed' CHECK(status IN ('proposed','accepted_for_review','rejected','superseded')),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(conversation_id) REFERENCES r14_conversations(id) ON DELETE SET NULL);
 CREATE TABLE IF NOT EXISTS r14_model_jobs(id TEXT PRIMARY KEY,model TEXT NOT NULL,status TEXT NOT NULL,progress_json TEXT NOT NULL DEFAULT '{}',error TEXT,created_by TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS r14_knowledge_docs(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,name TEXT NOT NULL,source TEXT NOT NULL,operator TEXT NOT NULL,content_sha256 TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r14_knowledge_chunks(id INTEGER PRIMARY KEY,document_id INTEGER NOT NULL,project_id INTEGER NOT NULL,chunk_index INTEGER NOT NULL,content TEXT NOT NULL,FOREIGN KEY(document_id) REFERENCES r14_knowledge_docs(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r14_reports(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,operator TEXT NOT NULL,report_type TEXT NOT NULL CHECK(report_type IN ('executive','technical')),model TEXT NOT NULL,context_sha256 TEXT NOT NULL,content TEXT NOT NULL,references_json TEXT NOT NULL DEFAULT '[]',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_r14_knowledge_project ON r14_knowledge_chunks(project_id,document_id);
 CREATE INDEX IF NOT EXISTS idx_r14_conversations_project ON r14_conversations(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r14_messages_conversation ON r14_messages(conversation_id,id);
 '''),
 (15,'r15_professional_reporting_collaboration','''
 CREATE TABLE IF NOT EXISTS r15_users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,display_name TEXT NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','operator','reviewer','client')),active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS r15_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES r15_users(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r15_project_members(project_id INTEGER NOT NULL,user_id INTEGER NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','operator','reviewer','viewer')),assigned_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(project_id,user_id),FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(user_id) REFERENCES r15_users(id) ON DELETE CASCADE,FOREIGN KEY(assigned_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_findings(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,fingerprint TEXT NOT NULL,title TEXT NOT NULL,summary TEXT NOT NULL,asset TEXT NOT NULL DEFAULT '',severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low','info')),confidence TEXT NOT NULL DEFAULT 'medium',status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_progress','remediated','retest_pending','verified_fixed','accepted','reopened','closed')),business_impact TEXT NOT NULL DEFAULT '',reproduction TEXT NOT NULL DEFAULT '',remediation TEXT NOT NULL DEFAULT '',references_json TEXT NOT NULL DEFAULT '[]',created_by INTEGER NOT NULL,assigned_to INTEGER,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(project_id,fingerprint),FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id),FOREIGN KEY(assigned_to) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_finding_comments(id INTEGER PRIMARY KEY,finding_id INTEGER NOT NULL,user_id INTEGER NOT NULL,comment TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(finding_id) REFERENCES r15_findings(id) ON DELETE CASCADE,FOREIGN KEY(user_id) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_finding_history(id INTEGER PRIMARY KEY,finding_id INTEGER NOT NULL,user_id INTEGER NOT NULL,action TEXT NOT NULL,from_value TEXT NOT NULL DEFAULT '',to_value TEXT NOT NULL DEFAULT '',detail TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(finding_id) REFERENCES r15_findings(id) ON DELETE CASCADE,FOREIGN KEY(user_id) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_evidence(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,finding_id INTEGER,name TEXT NOT NULL,media_type TEXT NOT NULL,size_bytes INTEGER NOT NULL,stored_path TEXT NOT NULL,sha256 TEXT NOT NULL,source_type TEXT NOT NULL,uploaded_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(finding_id) REFERENCES r15_findings(id) ON DELETE SET NULL,FOREIGN KEY(uploaded_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_compliance(id INTEGER PRIMARY KEY,finding_id INTEGER NOT NULL,framework TEXT NOT NULL,control_id TEXT NOT NULL,control_name TEXT NOT NULL,notes TEXT NOT NULL DEFAULT '',created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(finding_id,framework,control_id),FOREIGN KEY(finding_id) REFERENCES r15_findings(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_risk_acceptance(id INTEGER PRIMARY KEY,finding_id INTEGER NOT NULL,requested_by INTEGER NOT NULL,approver_name TEXT NOT NULL,justification TEXT NOT NULL,expires_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','expired','revoked')),decision_by INTEGER,decision_notes TEXT NOT NULL DEFAULT '',decided_at TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(finding_id) REFERENCES r15_findings(id) ON DELETE CASCADE,FOREIGN KEY(requested_by) REFERENCES r15_users(id),FOREIGN KEY(decision_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_reports(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,title TEXT NOT NULL,report_type TEXT NOT NULL CHECK(report_type IN ('executive','technical','combined')),content_json TEXT NOT NULL,content_html TEXT NOT NULL,content_sha256 TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','approved','published','withdrawn')),created_by INTEGER NOT NULL,approved_by INTEGER,published_at TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id),FOREIGN KEY(approved_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_client_tokens(id INTEGER PRIMARY KEY,report_id INTEGER NOT NULL,token_hash TEXT NOT NULL UNIQUE,client_label TEXT NOT NULL,expires_at TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(report_id) REFERENCES r15_reports(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r15_assessment_snapshots(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,label TEXT NOT NULL,finding_state_json TEXT NOT NULL,state_sha256 TEXT NOT NULL,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE INDEX IF NOT EXISTS idx_r15_findings_project ON r15_findings(project_id,status,severity); CREATE INDEX IF NOT EXISTS idx_r15_evidence_finding ON r15_evidence(finding_id); CREATE INDEX IF NOT EXISTS idx_r15_history_finding ON r15_finding_history(finding_id,created_at); CREATE INDEX IF NOT EXISTS idx_r15_reports_project ON r15_reports(project_id,status,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r15_members_user ON r15_project_members(user_id,project_id);
 '''),

 (16,'r15_compliance_and_approver_identity','''
 ALTER TABLE r15_risk_acceptance ADD COLUMN approver_user_id INTEGER REFERENCES r15_users(id);
 UPDATE r15_risk_acceptance SET approver_user_id=(SELECT id FROM r15_users WHERE lower(username)=lower(r15_risk_acceptance.approver_name) OR lower(display_name)=lower(r15_risk_acceptance.approver_name) ORDER BY id LIMIT 1) WHERE approver_user_id IS NULL;
 CREATE TABLE IF NOT EXISTS r15_external_compliance(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,source_type TEXT NOT NULL CHECK(source_type IN ('r6','r7','r10')),source_finding_id INTEGER NOT NULL,framework TEXT NOT NULL,control_id TEXT NOT NULL,control_name TEXT NOT NULL,notes TEXT NOT NULL DEFAULT '',created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(project_id,source_type,source_finding_id,framework,control_id),FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE INDEX IF NOT EXISTS idx_r15_external_compliance ON r15_external_compliance(project_id,source_type,source_finding_id);
 ''')
 ,(17,'r16_automation_extensibility',"""
 CREATE TABLE IF NOT EXISTS r16_workflows(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,name TEXT NOT NULL,definition_json TEXT NOT NULL,definition_sha256 TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0,created_by INTEGER NOT NULL,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_runs(id TEXT PRIMARY KEY,workflow_id INTEGER NOT NULL,project_id INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('queued','running','waiting_approval','completed','failed','cancelled','rejected')),trigger_type TEXT NOT NULL DEFAULT 'manual',trigger_ref TEXT,requested_by INTEGER,started_at TEXT,finished_at TEXT,error TEXT,result_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(workflow_id) REFERENCES r16_workflows(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(requested_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_node_runs(id INTEGER PRIMARY KEY,run_id TEXT NOT NULL,node_id TEXT NOT NULL,node_type TEXT NOT NULL,status TEXT NOT NULL,attempt INTEGER NOT NULL DEFAULT 0,started_at TEXT,finished_at TEXT,result_json TEXT NOT NULL DEFAULT '{}',error TEXT,UNIQUE(run_id,node_id),FOREIGN KEY(run_id) REFERENCES r16_runs(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r16_approvals(id INTEGER PRIMARY KEY,run_id TEXT NOT NULL,node_id TEXT NOT NULL,requested_by INTEGER,decision_by INTEGER,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','expired')),notes TEXT NOT NULL DEFAULT '',expires_at TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,decided_at TEXT,FOREIGN KEY(run_id) REFERENCES r16_runs(id) ON DELETE CASCADE,FOREIGN KEY(requested_by) REFERENCES r15_users(id),FOREIGN KEY(decision_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_schedules(id INTEGER PRIMARY KEY,workflow_id INTEGER NOT NULL,project_id INTEGER NOT NULL,interval_minutes INTEGER NOT NULL CHECK(interval_minutes BETWEEN 60 AND 43200),next_run_at TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,last_run_id TEXT,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(workflow_id) REFERENCES r16_workflows(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_events(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,event_type TEXT NOT NULL,payload_json TEXT NOT NULL,payload_sha256 TEXT NOT NULL,processed INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r16_plugins(id INTEGER PRIMARY KEY,plugin_id TEXT NOT NULL UNIQUE,version TEXT NOT NULL,manifest_json TEXT NOT NULL,manifest_sha256 TEXT NOT NULL,trusted_source TEXT NOT NULL,permissions_json TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','trusted','disabled','rejected')),created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_webhooks(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,url TEXT NOT NULL,secret_hash TEXT NOT NULL,secret_ciphertext TEXT NOT NULL,events_json TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_workers(id INTEGER PRIMARY KEY,worker_id TEXT NOT NULL UNIQUE,display_name TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,capabilities_json TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'registered',last_seen TEXT,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_worker_projects(worker_id INTEGER NOT NULL,project_id INTEGER NOT NULL,assigned_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(worker_id,project_id),FOREIGN KEY(worker_id) REFERENCES r16_workers(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(assigned_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r16_worker_jobs(id INTEGER PRIMARY KEY,worker_id INTEGER NOT NULL,run_id TEXT NOT NULL,project_id INTEGER NOT NULL,lease_token_hash TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'assigned',lease_expires_at TEXT NOT NULL,result_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,finished_at TEXT,UNIQUE(worker_id,run_id),FOREIGN KEY(worker_id) REFERENCES r16_workers(id),FOREIGN KEY(run_id) REFERENCES r16_runs(id) ON DELETE CASCADE,FOREIGN KEY(project_id) REFERENCES assessment_projects(id));
 CREATE TABLE IF NOT EXISTS r16_webhook_deliveries(id INTEGER PRIMARY KEY,webhook_id INTEGER NOT NULL,event_id INTEGER NOT NULL,status TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_error TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(webhook_id,event_id),FOREIGN KEY(webhook_id) REFERENCES r16_webhooks(id) ON DELETE CASCADE,FOREIGN KEY(event_id) REFERENCES r16_events(id) ON DELETE CASCADE);
 CREATE INDEX IF NOT EXISTS idx_r16_runs_project ON r16_runs(project_id,created_at DESC); CREATE INDEX IF NOT EXISTS idx_r16_schedules_due ON r16_schedules(enabled,next_run_at); CREATE INDEX IF NOT EXISTS idx_r16_events_pending ON r16_events(processed,created_at); CREATE INDEX IF NOT EXISTS idx_r16_worker_jobs_status ON r16_worker_jobs(status,lease_expires_at);
 """)
 ,(18,'r17_login_rate_limit',"""
 CREATE TABLE IF NOT EXISTS r17_login_attempts(id INTEGER PRIMARY KEY,bucket_key TEXT NOT NULL,attempted_at REAL NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_r17_login_attempts_bucket_time ON r17_login_attempts(bucket_key,attempted_at);
 """),
 (19,'r17_2_unified_execution_engine',"""
 CREATE TABLE IF NOT EXISTS r17_jobs(
  id TEXT PRIMARY KEY, project_id INTEGER NOT NULL, assessment_id TEXT, asset_id INTEGER, finding_id INTEGER, evidence_id INTEGER,
  owner_user_id INTEGER NOT NULL, authorization_id INTEGER NOT NULL, approval_id INTEGER, job_type TEXT NOT NULL, module TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','authorization_pending','approved','running','paused','cancelling','cancelled','completed','failed','timed_out','permission_denied')),
  idempotency_key TEXT, payload_json TEXT NOT NULL, result_json TEXT, error_json TEXT, progress REAL NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100),
  current_operation TEXT NOT NULL DEFAULT '', output_bytes INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  started_at TEXT, finished_at TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(asset_id) REFERENCES assets(id), FOREIGN KEY(owner_user_id) REFERENCES r15_users(id),
  FOREIGN KEY(authorization_id) REFERENCES authorization_documents(id), FOREIGN KEY(approval_id) REFERENCES r17_job_approvals(id)
 );
 CREATE UNIQUE INDEX IF NOT EXISTS idx_r17_jobs_idempotency ON r17_jobs(project_id,owner_user_id,idempotency_key) WHERE idempotency_key IS NOT NULL;
 CREATE INDEX IF NOT EXISTS idx_r17_jobs_project_status ON r17_jobs(project_id,status,created_at DESC);
 CREATE INDEX IF NOT EXISTS idx_r17_jobs_owner ON r17_jobs(owner_user_id,created_at DESC);
 CREATE TABLE IF NOT EXISTS r17_job_approvals(
  id INTEGER PRIMARY KEY, job_id TEXT NOT NULL, project_id INTEGER NOT NULL, requested_by INTEGER NOT NULL, decision_by INTEGER,
  status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','revoked','expired')), notes TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, decided_at TEXT, revoked_at TEXT,
  FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE, FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(requested_by) REFERENCES r15_users(id), FOREIGN KEY(decision_by) REFERENCES r15_users(id)
 );
 CREATE INDEX IF NOT EXISTS idx_r17_job_approvals_job ON r17_job_approvals(job_id,status);
 CREATE TABLE IF NOT EXISTS r17_job_events(
  id INTEGER PRIMARY KEY, job_id TEXT NOT NULL, sequence INTEGER NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL, previous_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(job_id,sequence),
  FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE
 );
 CREATE INDEX IF NOT EXISTS idx_r17_job_events_job ON r17_job_events(job_id,sequence);
 """)

 ,(20,'r17_4_assessment_orchestration','''
 CREATE TABLE IF NOT EXISTS r174_assessments(
  id TEXT PRIMARY KEY, project_id INTEGER NOT NULL, title TEXT NOT NULL, created_by INTEGER NOT NULL,
  current_stage TEXT NOT NULL CHECK(current_stage IN ('project','discovery','assessment','correlation','validation','evidence','reporting','closure','closed')),
  status TEXT NOT NULL CHECK(status IN ('pending_approval','active','blocked','failed','completed','closed')),
  plan_json TEXT NOT NULL, approval_status TEXT NOT NULL CHECK(approval_status IN ('pending','approved','rejected','revoked')),
  approved_by INTEGER, approved_at TEXT, report_id INTEGER, report_ids_json TEXT NOT NULL DEFAULT '[]', correlation_json TEXT NOT NULL DEFAULT '{}',
  evidence_check_json TEXT NOT NULL DEFAULT '{}', closure_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TEXT,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(created_by) REFERENCES r15_users(id), FOREIGN KEY(approved_by) REFERENCES r15_users(id),
  FOREIGN KEY(report_id) REFERENCES r15_reports(id)
 );
 CREATE TABLE IF NOT EXISTS r174_job_links(
  assessment_id TEXT NOT NULL, stage TEXT NOT NULL, operation_key TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1,
  job_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(assessment_id,stage,operation_key,attempt), UNIQUE(job_id),
  FOREIGN KEY(assessment_id) REFERENCES r174_assessments(id) ON DELETE CASCADE,
  FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE
 );
 CREATE TABLE IF NOT EXISTS r174_source_evidence(
  id INTEGER PRIMARY KEY, assessment_id TEXT NOT NULL, project_id INTEGER NOT NULL, job_id TEXT NOT NULL,
  analysis_id INTEGER NOT NULL, name TEXT NOT NULL, stored_path TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(assessment_id,analysis_id),
  FOREIGN KEY(assessment_id) REFERENCES r174_assessments(id) ON DELETE CASCADE,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE,
  FOREIGN KEY(analysis_id) REFERENCES r12_analyses(id) ON DELETE CASCADE
 );
 CREATE INDEX IF NOT EXISTS idx_r174_source_evidence_assessment ON r174_source_evidence(assessment_id,analysis_id);
 CREATE TABLE IF NOT EXISTS r174_correlation_groups(
  id INTEGER PRIMARY KEY, assessment_id TEXT NOT NULL, fingerprint TEXT NOT NULL, members_json TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'low', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(assessment_id,fingerprint), FOREIGN KEY(assessment_id) REFERENCES r174_assessments(id) ON DELETE CASCADE
 );
 CREATE TABLE IF NOT EXISTS r174_stage_events(
  id INTEGER PRIMARY KEY, assessment_id TEXT NOT NULL, sequence INTEGER NOT NULL, stage TEXT NOT NULL,
  event_type TEXT NOT NULL, payload_json TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
  previous_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(assessment_id,sequence),
  FOREIGN KEY(assessment_id) REFERENCES r174_assessments(id) ON DELETE CASCADE
 );
 CREATE INDEX IF NOT EXISTS idx_r174_assessment_project ON r174_assessments(project_id,updated_at DESC);
 CREATE INDEX IF NOT EXISTS idx_r174_job_links_assessment ON r174_job_links(assessment_id,stage,attempt);
 CREATE INDEX IF NOT EXISTS idx_r174_events_assessment ON r174_stage_events(assessment_id,sequence);
 ''')

 ,(21,'r17_7_local_ai_analyst_completion','''
 ALTER TABLE r14_settings ADD COLUMN embedding_model TEXT NOT NULL DEFAULT '';
 ALTER TABLE r14_messages ADD COLUMN grounding_json TEXT NOT NULL DEFAULT '{}';
 ALTER TABLE r14_knowledge_docs ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';
 CREATE TABLE IF NOT EXISTS r14_chunk_embeddings(
  id INTEGER PRIMARY KEY, chunk_id INTEGER NOT NULL UNIQUE, project_id INTEGER NOT NULL,
  model TEXT NOT NULL, dimensions INTEGER NOT NULL, embedding_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(chunk_id) REFERENCES r14_knowledge_chunks(id) ON DELETE CASCADE,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE
 );
 CREATE INDEX IF NOT EXISTS idx_r14_embeddings_project ON r14_chunk_embeddings(project_id,model);
 CREATE TABLE IF NOT EXISTS r14_evaluation_runs(
  id INTEGER PRIMARY KEY, suite_version TEXT NOT NULL, case_id TEXT NOT NULL,
  category TEXT NOT NULL, passed INTEGER NOT NULL CHECK(passed IN (0,1)),
  details_json TEXT NOT NULL, model TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 );
 CREATE INDEX IF NOT EXISTS idx_r14_eval_suite ON r14_evaluation_runs(suite_version,created_at DESC);
 ''' )

 ,(22,'r17_8_automation_extensibility', '''
 ALTER TABLE r16_runs ADD COLUMN execution_job_id TEXT;
 ALTER TABLE r17_jobs ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE r17_jobs ADD COLUMN execution_mode TEXT NOT NULL DEFAULT 'local' CHECK(execution_mode IN ('local','worker'));
 ALTER TABLE r17_jobs ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE r17_jobs ADD COLUMN next_attempt_at TEXT;
 ALTER TABLE r17_jobs ADD COLUMN dead_lettered_at TEXT;
 CREATE TABLE IF NOT EXISTS r17_job_dependencies(job_id TEXT NOT NULL,depends_on_job_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(job_id,depends_on_job_id),FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE,FOREIGN KEY(depends_on_job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE,CHECK(job_id<>depends_on_job_id));
 CREATE INDEX IF NOT EXISTS idx_r17_dependencies_parent ON r17_job_dependencies(depends_on_job_id);
 CREATE TABLE IF NOT EXISTS r17_dead_letters(id INTEGER PRIMARY KEY,job_id TEXT NOT NULL UNIQUE,final_error_json TEXT NOT NULL,attempts INTEGER NOT NULL,moved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,replayed_at TEXT,FOREIGN KEY(job_id) REFERENCES r17_jobs(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_schedule_locks(schedule_id INTEGER PRIMARY KEY,lock_token TEXT NOT NULL,locked_until TEXT NOT NULL,acquired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(schedule_id) REFERENCES r16_schedules(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_plugin_trust_keys(key_id TEXT PRIMARY KEY,public_key_b64 TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('active','revoked')),created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,revoked_at TEXT,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r178_plugin_grants(id INTEGER PRIMARY KEY,plugin_id TEXT NOT NULL,project_id INTEGER NOT NULL,capabilities_json TEXT NOT NULL,permissions_json TEXT NOT NULL,granted_by INTEGER NOT NULL,expires_at TEXT NOT NULL,revoked_at TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(granted_by) REFERENCES r15_users(id));
 CREATE INDEX IF NOT EXISTS idx_r178_plugin_grants ON r178_plugin_grants(plugin_id,project_id,expires_at);
 CREATE TABLE IF NOT EXISTS r178_plugin_revocations(plugin_id TEXT PRIMARY KEY,reason TEXT NOT NULL,revoked_by INTEGER NOT NULL,revoked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(revoked_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r178_plugin_audit(id INTEGER PRIMARY KEY,plugin_id TEXT NOT NULL,action TEXT NOT NULL,actor_id INTEGER,details_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(actor_id) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r178_worker_credentials(worker_id INTEGER PRIMARY KEY,cert_fingerprint TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,expires_at TEXT NOT NULL,revoked_at TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(worker_id) REFERENCES r16_workers(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_worker_heartbeats(id INTEGER PRIMARY KEY,worker_id INTEGER NOT NULL,received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,status TEXT NOT NULL,details_json TEXT NOT NULL DEFAULT '{}',FOREIGN KEY(worker_id) REFERENCES r16_workers(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_worker_leases(id INTEGER PRIMARY KEY,worker_id INTEGER NOT NULL,project_id INTEGER NOT NULL,job_id TEXT NOT NULL,lease_token_hash TEXT NOT NULL UNIQUE,status TEXT NOT NULL CHECK(status IN ('leased','completed','expired','revoked','rejected')),expires_at TEXT NOT NULL,heartbeat_at TEXT,result_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(worker_id) REFERENCES r16_workers(id),FOREIGN KEY(project_id) REFERENCES assessment_projects(id),FOREIGN KEY(job_id) REFERENCES r17_jobs(id));
 CREATE INDEX IF NOT EXISTS idx_r178_worker_lease ON r178_worker_leases(status,expires_at);
 CREATE TABLE IF NOT EXISTS r178_webhook_outbox(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,event_type TEXT NOT NULL,payload_json TEXT NOT NULL,payload_sha256 TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','delivering','delivered','failed','dead_letter')),attempts INTEGER NOT NULL DEFAULT 0,next_attempt_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,last_error TEXT,lock_token TEXT,locked_until TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,delivered_at TEXT,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_outbound_webhooks(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,url TEXT NOT NULL,secret_salt TEXT NOT NULL,events_json TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE TABLE IF NOT EXISTS r178_webhook_outbox_deliveries(id INTEGER PRIMARY KEY,outbox_id INTEGER NOT NULL,webhook_id INTEGER NOT NULL,attempt INTEGER NOT NULL,status TEXT NOT NULL,response_code INTEGER,error TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(outbox_id,webhook_id,attempt),FOREIGN KEY(outbox_id) REFERENCES r178_webhook_outbox(id) ON DELETE CASCADE,FOREIGN KEY(webhook_id) REFERENCES r178_outbound_webhooks(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_ci_replays(id INTEGER PRIMARY KEY,integration_id INTEGER NOT NULL,event_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(integration_id,event_id),FOREIGN KEY(integration_id) REFERENCES r178_ci_integrations(id) ON DELETE CASCADE);
 CREATE TABLE IF NOT EXISTS r178_ci_integrations(id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL,provider TEXT NOT NULL CHECK(provider IN ('github_actions','gitlab_ci','generic')),secret_hash TEXT NOT NULL,secret_ciphertext TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_by INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,FOREIGN KEY(created_by) REFERENCES r15_users(id));
 CREATE INDEX IF NOT EXISTS idx_r178_outbox_due ON r178_webhook_outbox(status,next_attempt_at);
 CREATE INDEX IF NOT EXISTS idx_r178_ci_project ON r178_ci_integrations(project_id,provider);
 CREATE UNIQUE INDEX IF NOT EXISTS idx_r178_asset_event_dedupe ON r16_events(event_type,json_extract(payload_json,'$.asset_change_id')) WHERE event_type='asset.change' AND json_extract(payload_json,'$.asset_change_id') IS NOT NULL;
 ''' )

 ,(23,'r17_14_ai_agent_orchestration',"""
 CREATE TABLE IF NOT EXISTS r1714_agent_runs(
  id TEXT PRIMARY KEY, project_id INTEGER NOT NULL, title TEXT NOT NULL, created_by INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending_review','approved','rejected','running','completed','partial','failed','cancelled')),
  plan_json TEXT NOT NULL, result_json TEXT NOT NULL DEFAULT '{}', reviewer_id INTEGER, reviewed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, started_at TEXT, finished_at TEXT,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(created_by) REFERENCES r15_users(id), FOREIGN KEY(reviewer_id) REFERENCES r15_users(id)
 );
 CREATE TABLE IF NOT EXISTS r1714_agent_tasks(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, project_id INTEGER NOT NULL, sequence INTEGER NOT NULL,
  agent_id TEXT NOT NULL, task_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','blocked')),
  result_json TEXT NOT NULL DEFAULT '{}', error_code TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  started_at TEXT, finished_at TEXT, UNIQUE(run_id,agent_id),
  FOREIGN KEY(run_id) REFERENCES r1714_agent_runs(id) ON DELETE CASCADE,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE
 );
 CREATE TABLE IF NOT EXISTS r1714_agent_reviews(
  id INTEGER PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, reviewer_id INTEGER NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')), notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(run_id) REFERENCES r1714_agent_runs(id) ON DELETE CASCADE,
  FOREIGN KEY(reviewer_id) REFERENCES r15_users(id)
 );
 CREATE TABLE IF NOT EXISTS r1714_agent_events(
  id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, sequence INTEGER NOT NULL, event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
  previous_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(run_id,sequence),
  FOREIGN KEY(run_id) REFERENCES r1714_agent_runs(id) ON DELETE CASCADE
 );
 CREATE TABLE IF NOT EXISTS r1714_agent_memory(
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, agent_id TEXT NOT NULL, run_id TEXT NOT NULL,
  task_id TEXT NOT NULL, memory_json TEXT NOT NULL, memory_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(project_id) REFERENCES assessment_projects(id) ON DELETE CASCADE,
  FOREIGN KEY(run_id) REFERENCES r1714_agent_runs(id) ON DELETE CASCADE,
  FOREIGN KEY(task_id) REFERENCES r1714_agent_tasks(id) ON DELETE CASCADE
 );
 CREATE INDEX IF NOT EXISTS idx_r1714_memory_agent ON r1714_agent_memory(project_id,agent_id,created_at DESC);
 CREATE INDEX IF NOT EXISTS idx_r1714_runs_project ON r1714_agent_runs(project_id,created_at DESC);
 CREATE INDEX IF NOT EXISTS idx_r1714_tasks_run ON r1714_agent_tasks(run_id,sequence);
 CREATE INDEX IF NOT EXISTS idx_r1714_tasks_status ON r1714_agent_tasks(status,created_at);
 CREATE INDEX IF NOT EXISTS idx_r1714_events_run ON r1714_agent_events(run_id,sequence);
 """)

]

def _connect(path=None):
 path=DB_PATH if path is None else path
 Path(path).parent.mkdir(parents=True,exist_ok=True)
 con=sqlite3.connect(path,timeout=15)
 con.row_factory=sqlite3.Row
 con.execute('PRAGMA foreign_keys=ON')
 con.execute('PRAGMA busy_timeout=15000')
 return con

@contextmanager
def _connection(path=None):
 con=_connect(path)
 try: yield con
 finally: con.close()

def _apply_sql(con,version,name,sql):
 checksum=hashlib.sha256(sql.encode('utf-8')).hexdigest()
 found=con.execute('SELECT name,checksum FROM schema_migrations WHERE version=?',(version,)).fetchone()
 if found:
  if found['name']!=name or found['checksum']!=checksum: raise RuntimeError(f'Migration {version} checksum/name mismatch; refusing unsafe startup.')
  return
 con.execute('BEGIN IMMEDIATE')
 try:
  for statement in sql.split(';'):
   if statement.strip(): con.execute(statement)
  if version==4:
   legacy=con.execute('SELECT f.id,f.scan_id,f.tool,f.title,f.detail,f.evidence,t.host FROM findings f JOIN scans s ON s.id=f.scan_id JOIN targets t ON t.id=s.target_id').fetchall()
   for item in legacy:
    asset=con.execute("SELECT id FROM assets WHERE asset_type='web' AND identifier=?",(item['host'],)).fetchone()
    content=(item['evidence'] or item['detail'] or '')[:50000]
    con.execute('INSERT OR IGNORE INTO evidence(asset_id,scan_id,finding_id,evidence_type,source_tool,title,content,content_sha256) VALUES(?,?,?,?,?,?,?,?)',((asset['id'] if asset else None),item['scan_id'],item['id'],'legacy_finding',item['tool'],item['title'],content,hashlib.sha256(content.encode()).hexdigest()))
  con.execute('INSERT INTO schema_migrations(version,name,checksum) VALUES(?,?,?)',(version,name,checksum))
  con.commit()
 except BaseException: con.rollback(); raise

def _apply_audit_chain(con):
 columns={r['name'] for r in con.execute('PRAGMA table_info(audit)').fetchall()}
 if 'previous_hash' not in columns: con.execute('ALTER TABLE audit ADD COLUMN previous_hash TEXT')
 if 'entry_hash' not in columns: con.execute('ALTER TABLE audit ADD COLUMN entry_hash TEXT')
 previous='0'*64
 for row in con.execute('SELECT id,event,detail,created_at FROM audit ORDER BY id').fetchall():
  digest=audit_digest(previous,row['id'],row['event'],row['detail'],row['created_at'] or '')
  con.execute('UPDATE audit SET previous_hash=?,entry_hash=? WHERE id=?',(previous,digest,row['id']))
  previous=digest
 con.execute("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END")
 con.execute("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END")

def _init_db_sync():
 with _connection() as con:
  con.execute('PRAGMA journal_mode=WAL')
  con.execute('CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY,name TEXT NOT NULL,checksum TEXT NOT NULL,applied_at TEXT DEFAULT CURRENT_TIMESTAMP)')
  for version,name,sql in (m for m in MIGRATIONS if m[0]<3): _apply_sql(con,version,name,sql)
  checksum=hashlib.sha256(b'audit-chain-v1').hexdigest(); found=con.execute('SELECT name,checksum FROM schema_migrations WHERE version=3').fetchone()
  if found:
   if found['name']!='tamper_evident_audit_chain' or found['checksum']!=checksum: raise RuntimeError('Migration 3 checksum/name mismatch; refusing unsafe startup.')
  else:
   con.execute('BEGIN IMMEDIATE')
   try:
    _apply_audit_chain(con)
    con.execute('INSERT INTO schema_migrations(version,name,checksum) VALUES(?,?,?)',(3,'tamper_evident_audit_chain',checksum)); con.commit()
   except BaseException: con.rollback(); raise
  for version,name,sql in (m for m in MIGRATIONS if m[0]>3): _apply_sql(con,version,name,sql)
  if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r17_job_events'").fetchone():
   con.execute("CREATE TRIGGER IF NOT EXISTS r17_job_events_no_update BEFORE UPDATE ON r17_job_events BEGIN SELECT RAISE(ABORT,'job events are append-only'); END")
   con.execute("CREATE TRIGGER IF NOT EXISTS r17_job_events_no_delete BEFORE DELETE ON r17_job_events BEGIN SELECT RAISE(ABORT,'job events are append-only'); END")
  if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r174_stage_events'").fetchone():
   con.execute("CREATE TRIGGER IF NOT EXISTS r174_stage_events_no_update BEFORE UPDATE ON r174_stage_events BEGIN SELECT RAISE(ABORT,'assessment stage events are append-only'); END")
   con.execute("CREATE TRIGGER IF NOT EXISTS r174_stage_events_no_delete BEFORE DELETE ON r174_stage_events BEGIN SELECT RAISE(ABORT,'assessment stage events are append-only'); END")
  if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r1714_agent_events'").fetchone():
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_events_no_update BEFORE UPDATE ON r1714_agent_events BEGIN SELECT RAISE(ABORT,'agent orchestration events are append-only'); END")
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_events_no_delete BEFORE DELETE ON r1714_agent_events BEGIN SELECT RAISE(ABORT,'agent orchestration events are append-only'); END")
  if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r1714_agent_reviews'").fetchone():
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_reviews_no_update BEFORE UPDATE ON r1714_agent_reviews BEGIN SELECT RAISE(ABORT,'agent review decisions are append-only'); END")
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_reviews_no_delete BEFORE DELETE ON r1714_agent_reviews BEGIN SELECT RAISE(ABORT,'agent review decisions are append-only'); END")
  if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r1714_agent_memory'").fetchone():
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_memory_no_update BEFORE UPDATE ON r1714_agent_memory BEGIN SELECT RAISE(ABORT,'agent memory records are append-only'); END")
   con.execute("CREATE TRIGGER IF NOT EXISTS r1714_agent_memory_no_delete BEFORE DELETE ON r1714_agent_memory BEGIN SELECT RAISE(ABORT,'agent memory records are append-only'); END")

async def init_db():
 async with _MIGRATION_LOCK: await asyncio.to_thread(_init_db_sync)

def _redact_audit_detail(detail):
 import re
 value=str(detail)[:20000]
 value=re.sub(r'(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}',r'\1[REDACTED]',value)
 value=re.sub(r'(?i)((?:password|passwd|token|api[_-]?key|secret|authorization|cookie|private[_-]?key)\s*[=:]\s*)([\"\']?)[^\s,;}\"\']+\2',r'\1[REDACTED]',value)
 value=re.sub(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----','[REDACTED_PRIVATE_KEY]',value,flags=re.S)
 return value

def _audit_sync(event,detail):
 detail=_redact_audit_detail(detail)
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  row=con.execute('SELECT id,entry_hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
  previous=row['entry_hash'] if row and row['entry_hash'] else '0'*64
  created=con.execute("SELECT strftime('%Y-%m-%d %H:%M:%S','now')").fetchone()[0]
  next_id=con.execute('SELECT COALESCE(MAX(id),0)+1 FROM audit').fetchone()[0]
  digest=audit_digest(previous,next_id,event,detail,created)
  con.execute('INSERT INTO audit(id,event,detail,created_at,previous_hash,entry_hash) VALUES(?,?,?,?,?,?)',(next_id,event,detail,created,previous,digest))
  con.commit()
async def audit(event:str,detail:str): await asyncio.to_thread(_audit_sync,event,detail)

def _consume_login_attempt_sync(combo_key,ip_key,now,window_seconds,combo_limit,ip_limit):
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  con.execute('DELETE FROM r17_login_attempts WHERE attempted_at<?',(now-window_seconds,))
  combo_count=con.execute('SELECT COUNT(*) FROM r17_login_attempts WHERE bucket_key=? AND attempted_at>=?',(combo_key,now-window_seconds)).fetchone()[0]
  ip_count=con.execute('SELECT COUNT(*) FROM r17_login_attempts WHERE bucket_key=? AND attempted_at>=?',(ip_key,now-window_seconds)).fetchone()[0]
  if combo_count>=combo_limit or ip_count>=ip_limit:
   con.commit(); return False
  con.executemany('INSERT INTO r17_login_attempts(bucket_key,attempted_at) VALUES(?,?)',((combo_key,now),(ip_key,now)))
  con.commit(); return True
async def consume_login_attempt(combo_key,ip_key,now,window_seconds,combo_limit,ip_limit):
 return await asyncio.to_thread(_consume_login_attempt_sync,combo_key,ip_key,now,window_seconds,combo_limit,ip_limit)

def _clear_login_attempts_sync(bucket_key):
 with _connection() as con: con.execute('DELETE FROM r17_login_attempts WHERE bucket_key=?',(bucket_key,)); con.commit()
async def clear_login_attempts(bucket_key): await asyncio.to_thread(_clear_login_attempts_sync,bucket_key)

def _rows_sync(sql,args):
 with _connection() as con: return [dict(x) for x in con.execute(sql,args).fetchall()]
async def rows(sql,args=()): return await asyncio.to_thread(_rows_sync,sql,args)

def _execute_sync(sql,args):
 with _connection() as con:
  cur=con.execute(sql,args); con.commit(); return cur.lastrowid
async def execute(sql,args=()): return await asyncio.to_thread(_execute_sync,sql,args)

def _create_r17_job_sync(values, approval_expiry, project_quota):
 import json
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  if values.get('idempotency_key'):
   old=con.execute('SELECT * FROM r17_jobs WHERE project_id=? AND owner_user_id=? AND idempotency_key=?',(values['project_id'],values['owner_user_id'],values['idempotency_key'])).fetchone()
   if old:
    con.commit(); return dict(old),False
  active=con.execute("SELECT COUNT(*) FROM r17_jobs WHERE project_id=? AND status IN ('queued','authorization_pending','approved','running','paused','cancelling')",(values['project_id'],)).fetchone()[0]
  if active>=project_quota:
   con.rollback(); raise ValueError('Project active-job quota reached.')
  con.execute("INSERT INTO r17_jobs(id,project_id,assessment_id,asset_id,finding_id,evidence_id,owner_user_id,authorization_id,job_type,module,status,idempotency_key,payload_json,execution_mode) VALUES(?,?,?,?,?,?,?,?,?,?,'authorization_pending',?,?,?)",(values['id'],values['project_id'],values.get('assessment_id'),values.get('asset_id'),values.get('finding_id'),values.get('evidence_id'),values['owner_user_id'],values['authorization_id'],values['job_type'],values['module'],values.get('idempotency_key'),json.dumps(values['payload'],separators=(',',':')),values.get('execution_mode','local')))
  approval=con.execute("INSERT INTO r17_job_approvals(job_id,project_id,requested_by,status,expires_at) VALUES(?,?,?,'pending',?)",(values['id'],values['project_id'],values['owner_user_id'],approval_expiry))
  con.execute('UPDATE r17_jobs SET approval_id=? WHERE id=?',(approval.lastrowid,values['id']))
  first_event=_redact_audit_detail(json.dumps({'status':'authorization_pending','module':values['module'],'job_type':values['job_type']},separators=(',',':')))
  previous='0'*64
  digest=hashlib.sha256(previous.encode()+b'\n'+first_event.encode()).hexdigest()
  con.execute("INSERT INTO r17_job_events(job_id,sequence,event_type,payload_json,payload_sha256,previous_hash) VALUES(?,1,'submitted',?,?,?)",(values['id'],first_event,digest,previous))
  result=con.execute('SELECT * FROM r17_jobs WHERE id=?',(values['id'],)).fetchone()
  con.commit(); return dict(result),True
async def create_r17_job(values,approval_expiry,project_quota=20):
 return await asyncio.to_thread(_create_r17_job_sync,values,approval_expiry,project_quota)

def _append_job_event_sync(job_id,event_type,payload_json):
 import json
 raw=str(payload_json).encode('utf-8')
 digest_input=raw
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  row=con.execute('SELECT sequence,payload_sha256 FROM r17_job_events WHERE job_id=? ORDER BY sequence DESC LIMIT 1',(job_id,)).fetchone()
  previous=row['payload_sha256'] if row else '0'*64
  sequence=(row['sequence'] if row else 0)+1
  digest=hashlib.sha256(previous.encode()+b'\n'+digest_input).hexdigest()
  con.execute('INSERT INTO r17_job_events(job_id,sequence,event_type,payload_json,payload_sha256,previous_hash) VALUES(?,?,?,?,?,?)',(job_id,sequence,event_type,payload_json,digest,previous))
  con.commit()
  return {'sequence':sequence,'payload_sha256':digest,'previous_hash':previous}
async def append_job_event(job_id,event_type,payload_json):
 return await asyncio.to_thread(_append_job_event_sync,job_id,event_type,payload_json)

def _verify_job_event_chain_sync(job_id):
 with _connection() as con:
  records=con.execute('SELECT sequence,payload_json,payload_sha256,previous_hash FROM r17_job_events WHERE job_id=? ORDER BY sequence',(job_id,)).fetchall()
 previous='0'*64
 for index,row in enumerate(records,start=1):
  expected=hashlib.sha256(previous.encode()+b'\n'+str(row['payload_json']).encode()).hexdigest()
  if row['sequence']!=index or row['previous_hash']!=previous or row['payload_sha256']!=expected:
   return {'valid':False,'checked':index,'invalid_sequence':row['sequence']}
  previous=row['payload_sha256']
 return {'valid':True,'checked':len(records),'head_hash':previous}
async def verify_job_event_chain(job_id): return await asyncio.to_thread(_verify_job_event_chain_sync,job_id)

def _verify_audit_sync():
 with _connection() as con: records=con.execute('SELECT id,event,detail,created_at,previous_hash,entry_hash FROM audit ORDER BY id').fetchall()
 previous='0'*64
 for index,row in enumerate(records,start=1):
  expected=audit_digest(previous,row['id'],row['event'],row['detail'],row['created_at'] or '')
  if row['previous_hash']!=previous or row['entry_hash']!=expected: return {'valid':False,'records_checked':index,'invalid_record_id':row['id']}
  previous=row['entry_hash']
 return {'valid':True,'records_checked':len(records),'head_hash':previous if records else None}
async def verify_audit_chain(): return await asyncio.to_thread(_verify_audit_sync)

def _backup_sync(destination):
 import os
 target=Path(destination); target.parent.mkdir(parents=True,exist_ok=True)
 with _connection() as src, _connection(target) as dst: src.backup(dst)
 raw=target.read_bytes(); return {'path':str(target),'size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
async def backup_database(destination:str): return await asyncio.to_thread(_backup_sync,destination)

def _integrity_sync():
 with _connection() as con:
  check=con.execute('PRAGMA integrity_check').fetchone()[0]; fk=con.execute('PRAGMA foreign_key_check').fetchall(); version=con.execute('SELECT COALESCE(MAX(version),0) FROM schema_migrations').fetchone()[0]
 return {'ok':check=='ok' and not fk,'integrity':check,'foreign_key_errors':len(fk),'schema_version':version}
async def integrity_check(): return await asyncio.to_thread(_integrity_sync)


def _claim_worker_job_sync(worker_id,run_id,project_id,lease_hash,expiry):
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  cur=con.execute("UPDATE r16_runs SET status='running',started_at=COALESCE(started_at,CURRENT_TIMESTAMP) WHERE id=? AND status='queued'",(run_id,))
  if cur.rowcount!=1:
   con.rollback(); return None
  cur=con.execute("INSERT INTO r16_worker_jobs(worker_id,run_id,project_id,lease_token_hash,status,lease_expires_at) VALUES(?,?,?,?,?,?) ON CONFLICT(worker_id,run_id) DO UPDATE SET lease_token_hash=excluded.lease_token_hash,status='leased',lease_expires_at=excluded.lease_expires_at,result_json='{}',finished_at=NULL",(worker_id,run_id,project_id,lease_hash,'leased',expiry))
  job=con.execute('SELECT id FROM r16_worker_jobs WHERE worker_id=? AND run_id=?',(worker_id,run_id)).fetchone()[0]
  con.commit(); return job
async def claim_worker_job(worker_id,run_id,project_id,lease_hash,expiry):
 return await asyncio.to_thread(_claim_worker_job_sync,worker_id,run_id,project_id,lease_hash,expiry)

def _claim_r178_job_sync(worker_id, job_id, project_id, lease_hash, expires_at):
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  worker=con.execute("SELECT status,capabilities_json FROM r16_workers WHERE id=?",(worker_id,)).fetchone()
  credential=con.execute("SELECT 1 FROM r178_worker_credentials WHERE worker_id=? AND revoked_at IS NULL AND expires_at>CURRENT_TIMESTAMP",(worker_id,)).fetchone()
  active_worker=con.execute("SELECT COUNT(*) n FROM r178_worker_leases WHERE worker_id=? AND status='leased' AND expires_at>CURRENT_TIMESTAMP",(worker_id,)).fetchone()['n']
  active_project=con.execute("SELECT COUNT(*) n FROM r178_worker_leases WHERE project_id=? AND status='leased' AND expires_at>CURRENT_TIMESTAMP",(project_id,)).fetchone()['n']
  assignment=con.execute('SELECT 1 FROM r16_worker_projects WHERE worker_id=? AND project_id=?',(worker_id,project_id)).fetchone()
  job=con.execute("SELECT status,project_id,execution_mode,job_type,authorization_id,approval_id,owner_user_id,asset_id,attempt_count FROM r17_jobs WHERE id=?",(job_id,)).fetchone()
  project=con.execute("SELECT status,authorization_document_id FROM assessment_projects WHERE id=?",(project_id,)).fetchone()
  authorization=con.execute("SELECT status,valid_until FROM authorization_documents WHERE id=?",(job['authorization_id'],)).fetchone() if job else None
  approval=con.execute("SELECT status,expires_at,decision_by,requested_by FROM r17_job_approvals WHERE id=? AND job_id=?",(job['approval_id'],job_id)).fetchone() if job else None
  asset=con.execute("SELECT a.scope_status,pa.relationship FROM assets a JOIN project_assets pa ON pa.asset_id=a.id WHERE a.id=? AND pa.project_id=?",(job['asset_id'],project_id)).fetchone() if job and job['asset_id'] is not None else None
  capabilities=json.loads(worker['capabilities_json']) if worker else []
  deps=con.execute("SELECT COUNT(*) AS n FROM r17_job_dependencies d JOIN r17_jobs p ON p.id=d.depends_on_job_id WHERE d.job_id=? AND p.status!='completed'",(job_id,)).fetchone()
  def _not_expired(value):
   try:
    parsed=datetime.fromisoformat(str(value).replace('Z','+00:00'))
    if parsed.tzinfo is None: parsed=parsed.replace(tzinfo=timezone.utc)
    return parsed>datetime.now(timezone.utc)
   except Exception: return False
  authorized=bool(project and project['status']=='active' and authorization and authorization['status']=='approved' and _not_expired(authorization['valid_until']) and project['authorization_document_id']==job['authorization_id'] and approval and approval['status']=='approved' and _not_expired(approval['expires_at']) and approval['decision_by'] and approval['decision_by']!=job['owner_user_id'] and approval['requested_by']==job['owner_user_id'] and asset and asset['scope_status']=='authorized' and asset['relationship']=='in_scope')
  if not worker or worker['status']!='registered' or not credential or active_worker>=1 or active_project>=4 or not assignment or not job or job['project_id']!=project_id or job['status']!='queued' or job['execution_mode']!='worker' or job['job_type'] not in capabilities or job['attempt_count']>=3 or not authorized or deps['n']:
   con.rollback(); return None
  cur=con.execute("UPDATE r17_jobs SET status='paused',current_operation='Leased to authenticated worker',updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='queued'",(job_id,))
  if cur.rowcount!=1: con.rollback(); return None
  cur=con.execute("INSERT INTO r178_worker_leases(worker_id,project_id,job_id,lease_token_hash,status,expires_at) VALUES(?,?,?,?,'leased',?)",(worker_id,project_id,job_id,lease_hash,expires_at))
  con.commit(); return cur.lastrowid

async def claim_r178_job(worker_id,job_id,project_id,lease_hash,expires_at):
 return await asyncio.to_thread(_claim_r178_job_sync,worker_id,job_id,project_id,lease_hash,expires_at)


def _claim_local_job_sync(job_id):
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  cur=con.execute("UPDATE r17_jobs SET status='running',started_at=COALESCE(started_at,CURRENT_TIMESTAMP),updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='queued' AND execution_mode='local' AND (next_attempt_at IS NULL OR next_attempt_at<=CURRENT_TIMESTAMP)",(job_id,))
  con.commit(); return cur.rowcount==1

async def claim_local_job(job_id):
 return await asyncio.to_thread(_claim_local_job_sync,job_id)


def _claim_r178_outbox_sync(event_id,token,expires_at):
 with _connection() as con:
  con.execute('BEGIN IMMEDIATE')
  cur=con.execute("UPDATE r178_webhook_outbox SET status='delivering',lock_token=?,locked_until=? WHERE id=? AND status IN ('pending','failed','delivering') AND next_attempt_at<=CURRENT_TIMESTAMP AND (locked_until IS NULL OR locked_until<=CURRENT_TIMESTAMP)",(token,expires_at,event_id))
  con.commit(); return cur.rowcount==1

async def claim_r178_outbox(event_id,token,expires_at):
 return await asyncio.to_thread(_claim_r178_outbox_sync,event_id,token,expires_at)
