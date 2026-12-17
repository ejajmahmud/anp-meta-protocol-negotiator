"""Core ANP meta-protocol capability negotiation and fallback codec selector."""
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
CONSTRAINT_RE = re.compile(r"^(>=|<=|>|<|\^|~|=)?(\d+)\.(\d+)\.(\d+)$")

DEFAULT_TRANSPORT_SCORES: Dict[str, int] = {
    "quic": 100,
    "wss": 90,
    "https": 80,
    "http3": 95,
    "http": 20,
}

DEFAULT_CODEC_SCORES: Dict[str, int] = {
    "application/anp+cbor": 100,
    "application/cbor": 95,
    "application/ld+json": 85,
    "application/json": 75,
}


class NegotiationError(ValueError):
    """Raised when capability envelopes or semver constraints are invalid."""


@dataclass(frozen=True)
class ProtocolOffer:
    """Capability offer or constraint for a single ANP protocol URI."""

    uri: str
    version: str = "1.0.0"
    version_range: str = ""
    transports: Tuple[str, ...] = ("https",)
    codecs: Tuple[str, ...] = ("application/json",)
    security_profiles: Tuple[str, ...] = ("did-wba-sig",)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ProtocolOffer":
        return cls(
            uri=str(raw["uri"]),
            version=str(raw.get("version", "1.0.0")),
            version_range=str(raw.get("version_range", "")),
            transports=tuple(str(t).lower() for t in raw.get("transports", ["https"])),
            codecs=tuple(str(c).lower() for c in raw.get("codecs", ["application/json"])),
            security_profiles=tuple(str(s).lower() for s in raw.get("security_profiles", ["did-wba-sig"])),
        )


@dataclass(frozen=True)
class NodeCapabilityEnvelope:
    """Full meta-protocol capability envelope advertised by an ANP node."""

    node_did: str
    protocols: Tuple[ProtocolOffer, ...]
    required_protocols: Tuple[str, ...] = ()
    allow_codec_fallback: bool = True

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "NodeCapabilityEnvelope":
        return cls(
            node_did=str(raw["node_did"]),
            protocols=tuple(ProtocolOffer.from_dict(p) for p in raw.get("protocols", [])),
            required_protocols=tuple(str(u) for u in raw.get("required_protocols", [])),
            allow_codec_fallback=bool(raw.get("allow_codec_fallback", True)),
        )


@dataclass(frozen=True)
class NegotiationPolicy:
    """Security and preference policy governing ANP negotiation."""

    disallow_plaintext_http: bool = True
    require_security_profile_overlap: bool = True
    preferred_transports: Tuple[str, ...] = ("wss", "https", "quic")
    preferred_codecs: Tuple[str, ...] = ("application/anp+cbor", "application/cbor", "application/ld+json", "application/json")


@dataclass(frozen=True)
class NegotiatedBinding:
    """Agreed protocol, version, transport, codec, and security binding."""

    uri: str
    version: str
    transport: str
    codec: str
    security_profile: str
    score: int
    used_fallback_codec: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "uri": self.uri,
            "version": self.version,
            "transport": self.transport,
            "codec": self.codec,
            "security_profile": self.security_profile,
            "score": self.score,
            "used_fallback_codec": self.used_fallback_codec,
        }


@dataclass(frozen=True)
class NegotiationResult:
    """Outcome of meta-protocol negotiation between two ANP nodes."""

    agreed: bool
    initiator_did: str
    responder_did: str
    selected_bindings: Tuple[NegotiatedBinding, ...]
    rejected_reasons: Tuple[str, ...]
    transcript_digest: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agreed": self.agreed,
            "initiator_did": self.initiator_did,
            "responder_did": self.responder_did,
            "selected_bindings": [b.to_dict() for b in self.selected_bindings],
            "rejected_reasons": list(self.rejected_reasons),
            "transcript_digest": self.transcript_digest,
        }


def _parse_semver(version: str) -> Tuple[int, int, int]:
    m = SEMVER_RE.match(version.strip())
    if not m:
        raise NegotiationError(f"Invalid semantic version '{version}'")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def semver_matches(version: str, constraint: str) -> bool:
    """Evaluate space-separated semver clauses (^, ~, >=, <=, >, <, =) against version."""
    ver = _parse_semver(version)
    expr = constraint.strip()
    if not expr:
        return True

    for token in expr.split():
        m = CONSTRAINT_RE.match(token)
        if not m:
            raise NegotiationError(f"Invalid semver constraint token '{token}'")
        op = m.group(1) or "="
        target = (int(m.group(2)), int(m.group(3)), int(m.group(4)))

        if op == "=" and ver != target:
            return False
        elif op == ">" and not (ver > target):
            return False
        elif op == ">=" and not (ver >= target):
            return False
        elif op == "<" and not (ver < target):
            return False
        elif op == "<=" and not (ver <= target):
            return False
        elif op == "^":
            upper = (target[0] + 1, 0, 0) if target[0] > 0 else (0, target[1] + 1, 0)
            if not (target <= ver < upper):
                return False
        elif op == "~":
            upper = (target[0], target[1] + 1, 0)
            if not (target <= ver < upper):
                return False
    return True


def _pick_best(candidates: Sequence[str], preferred: Sequence[str], score_map: Dict[str, int]) -> Tuple[str, int]:
    pref_rank = {item: (len(preferred) - i) * 10 for i, item in enumerate(preferred)}
    best = max(candidates, key=lambda c: (score_map.get(c, 50) + pref_rank.get(c, 0), c))
    return best, score_map.get(best, 50) + pref_rank.get(best, 0)


def negotiate_meta_protocol(
    initiator: NodeCapabilityEnvelope,
    responder: NodeCapabilityEnvelope,
    policy: Optional[NegotiationPolicy] = None,
) -> NegotiationResult:
    """Deterministically negotiate protocol URIs, versions, transports, and codecs."""
    cfg = policy or NegotiationPolicy()
    init_map = {p.uri: p for p in initiator.protocols}
    resp_map = {p.uri: p for p in responder.protocols}

    all_required = set(initiator.required_protocols) | set(responder.required_protocols)
    selected: List[NegotiatedBinding] = []
    reasons: List[str] = []

    for uri in sorted(set(init_map.keys()) | set(resp_map.keys())):
        a = init_map.get(uri)
        b = resp_map.get(uri)
        if a is None or b is None:
            if uri in all_required:
                reasons.append(f"Missing required protocol '{uri}' on peer")
            continue

        init_range = a.version_range or f">={a.version.split('.')[0]}.0.0 <{int(a.version.split('.')[0]) + 1}.0.0"
        resp_range = b.version_range or f">={b.version.split('.')[0]}.0.0 <{int(b.version.split('.')[0]) + 1}.0.0"

        candidate_versions = [v for v in (a.version, b.version) if semver_matches(v, init_range) and semver_matches(v, resp_range)]
        if not candidate_versions:
            reasons.append(f"Incompatible versions for '{uri}': {a.version} vs {b.version}")
            continue
        chosen_ver = max(candidate_versions, key=_parse_semver)

        shared_transports = [t for t in a.transports if t in b.transports]
        if cfg.disallow_plaintext_http:
            shared_transports = [t for t in shared_transports if t != "http"]
        if not shared_transports:
            reasons.append(f"No compliant shared transport for '{uri}'")
            continue
        chosen_transport, t_score = _pick_best(shared_transports, cfg.preferred_transports, DEFAULT_TRANSPORT_SCORES)

        shared_codecs = [c for c in a.codecs if c in b.codecs]
        used_fallback = False
        if not shared_codecs and initiator.allow_codec_fallback and responder.allow_codec_fallback:
            if "application/json" in (set(a.codecs) | set(b.codecs)):
                shared_codecs = ["application/json"]
                used_fallback = True
        if not shared_codecs:
            reasons.append(f"No compatible codec for '{uri}'")
            continue
        chosen_codec, c_score = _pick_best(shared_codecs, cfg.preferred_codecs, DEFAULT_CODEC_SCORES)
        if a.codecs and chosen_codec != a.codecs[0]:
            used_fallback = True

        shared_sec = [s for s in a.security_profiles if s in b.security_profiles]
        if cfg.require_security_profile_overlap and not shared_sec:
            reasons.append(f"No shared security profile for '{uri}'")
            continue
        chosen_sec = shared_sec[0] if shared_sec else "none"

        selected.append(
            NegotiatedBinding(
                uri=uri,
                version=chosen_ver,
                transport=chosen_transport,
                codec=chosen_codec,
                security_profile=chosen_sec,
                score=t_score + c_score,
                used_fallback_codec=used_fallback,
            )
        )

    agreed = bool(selected) and not any(
        req not in {b.uri for b in selected} for req in all_required
    )
    if not selected and not reasons:
        reasons.append("No overlapping protocols advertised")

    transcript = {
        "agreed": agreed,
        "initiator": initiator.node_did,
        "responder": responder.node_did,
        "bindings": [b.to_dict() for b in selected],
        "reasons": reasons,
    }
    digest = hashlib.sha256(json.dumps(transcript, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return NegotiationResult(
        agreed=agreed,
        initiator_did=initiator.node_did,
        responder_did=responder.node_did,
        selected_bindings=tuple(selected),
        rejected_reasons=tuple(reasons),
        transcript_digest=digest,
    )
