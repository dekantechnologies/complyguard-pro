# -*- coding: utf-8 -*-
import json
import os
import shutil
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.append(os.path.abspath(os.path.join(_HERE, "..")))

from complyguard_pro import (
    ReversiblePIIVault,
    detect_verified_pii_spans,
    export_eu_ai_act_dossier_html,
    scan_repo_for_aibom,
    verify_hkid_mod11,
    verify_iban_mod97,
    verify_luhn_card,
    verify_sg_nric_mod11,
    verify_us_ssn,
)
from complyguard_mcp_server import handle_rpc
try:
    from pro_suite.enterprise_aibom_and_batch_vault import (
        render_whitelabel_eu_ai_act_certificate,
        sanitize_jsonl_rag_corpus,
    )
    _HAS_PRO_SUITE = True
except ImportError:
    _HAS_PRO_SUITE = False


class TestComplyGuardProV10(unittest.TestCase):
    def test_1_luhn_card_checksum_passes_real_visa_and_rejects_bad_check_digit(self):
        self.assertTrue(verify_luhn_card("4532-0151-1283-0366"))
        self.assertFalse(verify_luhn_card("4532-0151-1283-0367"))
        # 13-digit Unix millisecond timestamp must never be flagged as a credit card
        self.assertFalse(verify_luhn_card("1734681600123"))

    def test_2_hkid_mod11_checksum_passes_valid_and_rejects_forged(self):
        self.assertTrue(verify_hkid_mod11("A123456(3)"))
        self.assertFalse(verify_hkid_mod11("A123456(9)"))

    def test_3_sg_nric_mod11_checksum_passes_valid_and_rejects_forged(self):
        self.assertTrue(verify_sg_nric_mod11("S1234567D"))
        self.assertFalse(verify_sg_nric_mod11("S1234567Z"))

    def test_4_iban_iso7064_mod97_passes_valid_and_rejects_corrupted(self):
        self.assertTrue(verify_iban_mod97("DE89 3704 0044 0532 0130 00"))
        self.assertTrue(verify_iban_mod97("GB29 NWBK 6016 1331 9268 19"))
        self.assertFalse(verify_iban_mod97("DE89 3704 0044 0532 0130 01"))

    def test_5_us_ssn_ssa_rules_and_context_suppression(self):
        self.assertTrue(verify_us_ssn("234-56-7891", "SSN: "))
        self.assertFalse(verify_us_ssn("666-12-3456", "SSN: "))
        self.assertFalse(verify_us_ssn("912-34-5678", "SSN: "))
        self.assertFalse(verify_us_ssn("234-56-7891", "order: "))

    def test_6_uuids_git_shas_and_order_timestamps_produce_zero_false_positives(self):
        benign_dev_payload = (
            "trace_id=550e8400-e29b-41d4-a716-446655440000 "
            "commit=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
            "timestamp=1734681600000 order_id=4532015112830366 user=demo@example.com"
        )
        self.assertEqual(len(detect_verified_pii_spans(benign_dev_payload)), 0)

    def test_7_bijective_reversible_vault_pseudonymize_and_rehydrate_roundtrip(self):
        vault = ReversiblePIIVault()
        prompt = "Refund Visa 4532-0151-1283-0366 and IBAN DE89370400440532013000 for HKID A123456(3) (alice.wong@clientcorp.hk)."
        res = vault.pseudonymize(prompt)
        self.assertEqual(res["entities_redacted"], 4)
        self.assertNotIn("4532-0151-1283-0366", res["sanitized_text"])
        self.assertNotIn("A123456(3)", res["sanitized_text"])
        self.assertIn("[[PII_CREDIT_CARD_01]]", res["sanitized_text"])
        self.assertIn("[[PII_HKID_01]]", res["sanitized_text"])

        llm_reply = "Confirmed refund to [[PII_CREDIT_CARD_01]] and notified [[PII_EMAIL_01]] (ID [[PII_HKID_01]])."
        restored = vault.rehydrate(llm_reply)
        self.assertIn("4532-0151-1283-0366", restored)
        self.assertIn("alice.wong@clientcorp.hk", restored)
        self.assertIn("A123456(3)", restored)

    def test_8_cyclonedx_1_6_aibom_and_eu_ai_act_high_risk_detection(self):
        tmp = tempfile.mkdtemp(prefix="cg_aibom_")
        try:
            with open(os.path.join(tmp, "underwriting_agent.py"), "w", encoding="utf-8") as wf:
                wf.write("from openai import OpenAI\nimport qdrant_client\ndef run_credit_score(): return 'gpt-5'\n")
            rep = scan_repo_for_aibom(tmp, "FinTech Credit AI")
            self.assertEqual(rep["cyclonedx_1_6_aibom"]["bomFormat"], "CycloneDX")
            self.assertEqual(rep["cyclonedx_1_6_aibom"]["specVersion"], "1.6")
            self.assertGreaterEqual(rep["ai_components_count"], 2)
            self.assertIn("HIGH_RISK_ANNEX_III", rep["eu_ai_act_risk_tier"])
            html_doc = export_eu_ai_act_dossier_html(rep, "FinTech Ltd")
            self.assertIn("CycloneDX", html_doc)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_9_mcp_server_protocol_and_roundtrip(self):
        init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "complyguard-pro-mcp")
        tl = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tl["result"]["tools"]), 3)
        c1 = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pseudonymize_prompt_pii", "arguments": {"text": "HKID A123456(3)"}}})
        san = json.loads(c1["result"]["content"][0]["text"])["sanitized_text"]
        self.assertIn("[[PII_HKID_", san)
        c2 = handle_rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rehydrate_llm_response", "arguments": {"llm_response": f"Verified {san}"}}})
        rest = json.loads(c2["result"]["content"][0]["text"])["restored_text"]
        self.assertEqual(rest, "Verified HKID A123456(3)")

    @unittest.skipUnless(_HAS_PRO_SUITE, "Pro Suite tested when running inside Commercial Bundle")
    def test_10_pro_suite_batch_rag_jsonl_sanitizer_and_whitelabel_dossier(self):
        tmp = tempfile.mkdtemp(prefix="cg_pro_")
        try:
            in_jl = os.path.join(tmp, "rag_raw.jsonl")
            out_jl = os.path.join(tmp, "rag_clean.jsonl")
            map_j = os.path.join(tmp, "vault_map.json")
            with open(in_jl, "w", encoding="utf-8") as wf:
                wf.write(json.dumps({"doc": "Customer S1234567D paid via DE89370400440532013000"}) + "\n")
                wf.write(json.dumps({"doc": "Benign trace 550e8400-e29b-41d4-a716-446655440000"}) + "\n")
            stats = sanitize_jsonl_rag_corpus(in_jl, out_jl, map_j)
            self.assertEqual(stats["records_processed"], 2)
            self.assertEqual(stats["total_entities_redacted"], 2)
            with open(out_jl, encoding="utf-8") as rf_out:
                self.assertNotIn("S1234567D", rf_out.read())

            with open(os.path.join(tmp, "bot.py"), "w", encoding="utf-8") as bf:
                bf.write("from anthropic import Anthropic\nmodel = 'claude-sonnet'\n")
            cert = render_whitelabel_eu_ai_act_certificate(tmp, "Client SaaS", "LexAudit Partners", "#0F766E")
            self.assertIn("LEXAUDIT PARTNERS", cert["whitelabel_html"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_11_v20_hybrid_contextual_ner_and_software_id_veto(self):
        vault_hyb = ReversiblePIIVault(include_contextual_ner=True)
        txt = (
            "Patient Dr. Krisztián Szöllösy resides at 742 Evergreen Ave Apt. 4B, Austin, TX 78701 "
            "(trace_id=550e8400-e29b-41d4-a716-446655440000 timestamp=1734681600123)."
        )
        res = vault_hyb.pseudonymize(txt)
        self.assertNotIn("Krisztián Szöllösy", res["sanitized_text"])
        self.assertNotIn("742 Evergreen Ave", res["sanitized_text"])
        # Software UUID and 13-digit ms epoch must remain completely uncorrupted!
        self.assertIn("550e8400-e29b-41d4-a716-446655440000", res["sanitized_text"])
        self.assertIn("1734681600123", res["sanitized_text"])
        self.assertEqual(vault_hyb.rehydrate(res["sanitized_text"]), txt)


if __name__ == "__main__":
    unittest.main()
