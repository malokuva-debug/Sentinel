import pytest
from backend.app.posture_artifacts_r1720 import analyze_sbom, analyze_iam_policies, analyze_database_settings, analyze_registered_artifacts

def test_sbom_reports_supplied_cve_without_claiming_validation():
    r=analyze_sbom({'components':[{'name':'demo','version':'1.0','purl':'pkg:pypi/demo@1.0','known_vulnerabilities':['CVE-2024-12345']}]})
    assert r['observations'][0]['classification']=='reported_vulnerability_reference'
    assert r['observations'][0]['requires_advisory_verification'] is True
    assert 'no external advisory' in r['limitation']

def test_sbom_rejects_oversized_input():
    with pytest.raises(ValueError): analyze_sbom({'components':[{}]*5001})

def test_iam_wildcard_actions_and_principals_flagged():
    r=analyze_iam_policies([{'Statement':[{'Effect':'Allow','Action':'*','Resource':'*','Principal':'*'}]}])
    classes={x['classification'] for x in r['observations']}
    assert classes=={'wildcard_action_or_resource','wildcard_principal'}
    assert all(x['requires_contextual_review'] for x in r['observations'])

def test_iam_does_not_flag_narrow_policy():
    r=analyze_iam_policies([{'Statement':[{'Effect':'Allow','Action':['s3:GetObject'],'Resource':['arn:aws:s3:::example/*']}]}])
    assert r['observations']==[]

def test_database_settings_redacts_values_and_checks_explicit_booleans():
    r=analyze_database_settings({'require_ssl':False,'remote_admin':False,'password':'do-not-output'})
    assert r['observations']==[{'control':'tls_required','classification':'configuration_deviation_observed','expected':True,'observed_type':'bool'}]
    assert 'do-not-output' not in str(r)

def test_artifact_bundle_handles_missing_inputs():
    r=analyze_registered_artifacts('{}')
    assert r['status']=='no_supported_artifacts'
    assert r['confirmed_vulnerabilities']==0

def test_artifact_bundle_analyzes_explicit_registered_evidence():
    r=analyze_registered_artifacts({'sbom':{'components':[{'name':'x','version':'2','known_vulnerabilities':['CVE-2025-0001']}]},'database_security_settings':{'public_bind':True}})
    assert r['status']=='artifact_posture_analyzed'
    assert r['sbom']['components_reviewed']==1
    assert r['database']['observations'][0]['control']=='public_bind_disabled'
    assert r['confirmed_vulnerabilities']==0

def test_policy_input_limits():
    with pytest.raises(ValueError): analyze_iam_policies([{}]*201)
