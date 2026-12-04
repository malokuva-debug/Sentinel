import unittest
from backend.app import ai_offensive_catalog_r1712 as ai

class AIOffensiveCatalogTests(unittest.TestCase):
    def test_external_ai_security_candidates_are_catalogued(self):
        data=ai.catalog(); tools={x['id']:x for x in data['external_tools']}
        self.assertTrue({'shannon','bugtraceai','pentagi','hexstrike_ai','strix_legacy','garak','pyrit','promptfoo','inspect_ai'} <= set(tools))
        self.assertEqual(tools['strix_legacy']['integration_state'],'rejected_archived')
        self.assertEqual(tools['shannon']['execution_risk'],'critical')
        self.assertEqual(tools['pentagi']['execution_risk'],'critical')
        self.assertTrue(all(x['source'].startswith('https://') for x in tools.values()))

    def test_internal_agent_ids_and_capability_references_are_unique_and_valid(self):
        data=ai.catalog(); agents=data['internal_agents']; ids=[x['id'] for x in agents]
        self.assertEqual(len(ids),len(set(ids)))
        known=set(ids)
        for group in data['capability_groups']:
            self.assertTrue(set(group['agent_ids']) <= known)

    def test_no_external_agent_or_autonomous_exploit_execution_enabled(self):
        policy=ai.catalog()['policy']
        self.assertEqual(policy['external_agent_execution'],'disabled')
        self.assertEqual(policy['autonomous_exploitation'],'disabled')
        self.assertTrue(policy['authorization_required_for_target_operations'])
        self.assertTrue(policy['independent_reviewer_required_for_high_risk_operations'])

    def test_catalog_returns_defensive_copy(self):
        first=ai.catalog(); first['policy']['autonomous_exploitation']='enabled'
        self.assertEqual(ai.catalog()['policy']['autonomous_exploitation'],'disabled')

if __name__=='__main__': unittest.main()
