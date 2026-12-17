"""ANP Meta-Protocol Negotiator: negotiates capability envelopes, transports, and fallback codecs."""
from .core import (
    NegotiatedBinding,
    NegotiationError,
    NegotiationPolicy,
    NegotiationResult,
    NodeCapabilityEnvelope,
    ProtocolOffer,
    negotiate_meta_protocol,
    semver_matches,
)

__version__ = "0.1.0"
__all__ = [
    "NegotiatedBinding",
    "NegotiationError",
    "NegotiationPolicy",
    "NegotiationResult",
    "NodeCapabilityEnvelope",
    "ProtocolOffer",
    "negotiate_meta_protocol",
    "semver_matches",
]
