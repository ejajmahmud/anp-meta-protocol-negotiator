"""CLI entrypoint for anp-meta-protocol-negotiator."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import (
    NegotiationError,
    NegotiationPolicy,
    NodeCapabilityEnvelope,
    ProtocolOffer,
    negotiate_meta_protocol,
)


def _demo_envelopes() -> tuple:
    init = NodeCapabilityEnvelope(
        node_did="did:wba:planner.mesh.org",
        protocols=(
            ProtocolOffer(
                uri="https://agent-network-protocol.com/spec/ad/v1",
                version="1.4.0",
                version_range="^1.0.0",
                transports=("quic", "wss", "https"),
                codecs=("application/anp+cbor", "application/ld+json", "application/json"),
            ),
            ProtocolOffer(
                uri="https://agent-network-protocol.com/spec/commerce/v2",
                version="2.1.0",
                transports=("wss",),
                codecs=("application/json",),
            ),
        ),
        required_protocols=("https://agent-network-protocol.com/spec/ad/v1",),
    )
    resp = NodeCapabilityEnvelope(
        node_did="did:wba:worker.partner.net",
        protocols=(
            ProtocolOffer(
                uri="https://agent-network-protocol.com/spec/ad/v1",
                version="1.2.0",
                version_range=">=1.1.0 <2.0.0",
                transports=("https", "http"),
                codecs=("application/ld+json", "application/json"),
            ),
        ),
    )
    return init, resp


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="anp-meta-protocol-negotiator", description="Negotiate ANP meta-protocol capability envelopes.")
    parser.add_argument("--demo", action="store_true", help="Run built-in ANP negotiation scenario")
    parser.add_argument("--input", type=str, help="Path to JSON file with {initiator, responder}")
    parser.add_argument("--allow-http", action="store_true", help="Allow plaintext http transport")
    args = parser.parse_args(argv)

    policy = NegotiationPolicy(disallow_plaintext_http=not args.allow_http)

    if args.demo:
        init, resp = _demo_envelopes()
        res = negotiate_meta_protocol(init, resp, policy)
        print(json.dumps({"demo": True, "result": res.to_dict()}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <file.json> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        init = NodeCapabilityEnvelope.from_dict(raw["initiator"])
        resp = NodeCapabilityEnvelope.from_dict(raw["responder"])
        res = negotiate_meta_protocol(init, resp, policy)
    except (OSError, KeyError, json.JSONDecodeError, NegotiationError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.agreed else 1


if __name__ == "__main__":
    raise SystemExit(main())
