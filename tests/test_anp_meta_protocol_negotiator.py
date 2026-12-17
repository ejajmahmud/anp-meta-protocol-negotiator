"""Unit tests for anp-meta-protocol-negotiator."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from anp_meta_protocol_negotiator import (
    NegotiationError,
    NegotiationPolicy,
    NodeCapabilityEnvelope,
    ProtocolOffer,
    negotiate_meta_protocol,
    semver_matches,
)
from anp_meta_protocol_negotiator.cli import main as cli_main


class TestAnpMetaProtocolNegotiator(unittest.TestCase):
    def test_semver_matching_ranges(self) -> None:
        self.assertTrue(semver_matches("1.4.2", "^1.2.0"))
        self.assertFalse(semver_matches("2.0.0", "^1.2.0"))
        self.assertTrue(semver_matches("1.2.9", "~1.2.3"))
        self.assertFalse(semver_matches("1.3.0", "~1.2.3"))
        self.assertTrue(semver_matches("1.5.0", ">=1.0.0 <2.0.0"))

    def test_invalid_semver_raises(self) -> None:
        with self.assertRaises(NegotiationError):
            semver_matches("1.x", "^1.0.0")

    def test_negotiates_fallback_codec_and_blocks_http(self) -> None:
        a = NodeCapabilityEnvelope(
            node_did="did:wba:a.org",
            protocols=(
                ProtocolOffer(
                    uri="https://anp.org/ad",
                    version="1.3.0",
                    transports=("wss", "https", "http"),
                    codecs=("application/anp+cbor", "application/ld+json"),
                ),
            ),
            required_protocols=("https://anp.org/ad",),
        )
        b = NodeCapabilityEnvelope(
            node_did="did:wba:b.org",
            protocols=(
                ProtocolOffer(
                    uri="https://anp.org/ad",
                    version="1.1.0",
                    transports=("http", "https"),
                    codecs=("application/ld+json",),
                ),
            ),
        )
        res = negotiate_meta_protocol(a, b)
        self.assertTrue(res.agreed)
        binding = res.selected_bindings[0]
        self.assertEqual(binding.transport, "https")
        self.assertEqual(binding.codec, "application/ld+json")
        self.assertTrue(binding.used_fallback_codec)
        self.assertEqual(binding.version, "1.3.0")

    def test_fails_when_required_protocol_missing(self) -> None:
        a = NodeCapabilityEnvelope(
            node_did="did:wba:a.org",
            protocols=(ProtocolOffer(uri="https://anp.org/core"), ProtocolOffer(uri="https://anp.org/pay")),
            required_protocols=("https://anp.org/pay",),
        )
        b = NodeCapabilityEnvelope(
            node_did="did:wba:b.org",
            protocols=(ProtocolOffer(uri="https://anp.org/core"),),
        )
        res = negotiate_meta_protocol(a, b)
        self.assertFalse(res.agreed)
        self.assertTrue(any("pay" in r for r in res.rejected_reasons))

    def test_security_profile_mismatch_rejected(self) -> None:
        a = NodeCapabilityEnvelope(
            node_did="did:wba:a.org",
            protocols=(ProtocolOffer(uri="https://anp.org/core", security_profiles=("mtls",)),),
        )
        b = NodeCapabilityEnvelope(
            node_did="did:wba:b.org",
            protocols=(ProtocolOffer(uri="https://anp.org/core", security_profiles=("did-wba-sig",)),),
        )
        res = negotiate_meta_protocol(a, b, NegotiationPolicy(require_security_profile_overlap=True))
        self.assertFalse(res.agreed)
        self.assertIn("No shared security profile", res.rejected_reasons[0])

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["result"]["agreed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "neg.json"
            payload = {
                "initiator": {"node_did": "did:wba:a.org", "protocols": [{"uri": "urn:anp:1", "transports": ["https"]}]},
                "responder": {"node_did": "did:wba:b.org", "protocols": [{"uri": "urn:anp:1", "transports": ["https"]}]},
            }
            p.write_text(json.dumps(payload), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["agreed"])
