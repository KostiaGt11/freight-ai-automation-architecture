import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "qa"))
import make_blueprint_auditor as auditor


class TestMakeBlueprintAuditor(unittest.TestCase):
    def test_valid_iml_expressions(self):
        self.assertIsNone(auditor.validate_make_iml_expr('if(1.ok = "yes"; trim(1.name); emptystring)'))
        self.assertIsNone(auditor.validate_make_iml_expr('ifempty(1.title; "default")'))
        self.assertIsNone(auditor.validate_make_iml_expr('escapeJSON(lower(1.text))'))

    def test_forbidden_iml_functions_flagged(self):
        err = auditor.validate_make_iml_expr('toJSON(1.payload)')
        self.assertIsNotNone(err)
        self.assertIn("forbidden", err)

        err2 = auditor.validate_make_iml_expr('startsWith(1.text; "hi")')
        self.assertIsNotNone(err2)
        self.assertIn("forbidden", err2)

    def test_wrong_arity_flagged(self):
        err = auditor.validate_make_iml_expr('if(1.a = 1; "only_two")')
        self.assertIsNotNone(err)
        self.assertIn("expects 3 args", err)

    def test_empty_string_literal_detector(self):
        hits = auditor.find_iml_empty_string_literals('{{ifempty(1.text; "")}}')
        self.assertEqual(len(hits), 1)
        clean = auditor.find_iml_empty_string_literals('{{ifempty(1.text; emptystring)}}')
        self.assertEqual(len(clean), 0)

    def test_retired_module_flagged(self):
        doc = {
            "name": "Bad Scenario",
            "flow": [{"id": 7, "module": "google-email:ActionSendEmail", "mapper": {}}],
        }
        issues = auditor.audit_scenario(doc)
        self.assertTrue(any("retired module" in i for i in issues))

    def test_cross_tenant_datastore_and_secret_leak(self):
        doc = {
            "name": "Tenant A",
            "flow": [
                {"id": 2, "module": "datastore:GetRecord", "parameters": {"datastore": 999999}, "mapper": {}},
                {"id": 3, "module": "http:MakeRequest", "mapper": {"token": "TENANT_B_SECRET"}},
            ],
        }
        expected = {
            "allowed_datastores": [200001],
            "webhook_secret": "TENANT_A_SECRET",
            "forbidden_markers": ["TENANT_B_SECRET"],
        }
        issues = auditor.audit_scenario(doc, expected=expected)
        self.assertTrue(any("unauthorized datastore" in i for i in issues))
        self.assertTrue(any("expected webhook secret" in i for i in issues))
        self.assertTrue(any("cross-tenant marker leaked" in i for i in issues))

    def test_broken_json_body_flagged(self):
        doc = {
            "name": "Broken JSON",
            "flow": [
                {
                    "id": 9,
                    "module": "http:MakeRequest",
                    "mapper": {"jsonStringBodyContent": '{"a": 1, }'},
                }
            ],
        }
        issues = auditor.audit_scenario(doc)
        self.assertTrue(any("invalid jsonStringBodyContent" in i for i in issues))

    def test_deprecated_gemini_model_flagged(self):
        doc = {
            "name": "Old Model",
            "flow": [{"id": 4, "module": "google-gemini-ai:createChatCompletion", "mapper": {"model": "gemini-2.0-flash"}}],
        }
        issues = auditor.audit_scenario(doc)
        self.assertTrue(any("deprecated Gemini model" in i for i in issues))


if __name__ == "__main__":
    unittest.main()
