"""Unified deterministic Xray routing compiler, 1.6.17->1.6.18 migrator, and invariant validator.

Eliminates ad-hoc JSON splicing ("insert rule before bracket X") across BetterNode 1.6.18
and Control Plane. Every profile — whether newly generated or migrated from 1.6.17 — is parsed
semantically into 5 strict tiers, updated declaratively by service slot, re-emitted in canonical
order, and validated against hard invariants before it can ever be written or pushed to Remnawave.

Canonical Rule Tiers (evaluated top-to-bottom by Xray):
  Tier 0: system_api       — Remnawave API inbound/outbound rules (if present)
  Tier 1: security_blocks  — Private/bogon IPs, dangerous TCP/UDP ports, BitTorrent -> BLOCK
  Tier 2: service_routes   — Fixed slot order: spotify -> ai -> youtube -> reddit
  Tier 3: custom_rules     — Any non-standard operator rules preserved from 1.6.17 (ALWAYS before catch-all!)
  Tier 4: catchall_egress  — catchall_v6 (ip: ["::/0"]) -> catchall_default (network: "tcp,udp")

Hard Invariants (validate_xray_routing):
  1. No rule (domain/service/custom) may appear AFTER catchall_v6 or catchall_default.
  2. Every outboundTag referenced by routing.rules must exist in outbounds (except built-in API).
  3. No duplicate outbound tags.
  4. All security BLOCK rules must precede service_routes and catchall_egress.
  5. No duplicate managed service slots.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from betternode.models import ValidationError


# Canonical ordering for managed service slots inside Tier 2
SERVICE_SLOT_ORDER: tuple[str, ...] = ("spotify", "ai", "youtube", "reddit")

# Canonical ordering for known outbounds (unknown/custom outbounds are preserved after these)
CANONICAL_OUTBOUND_PRIORITY: dict[str, int] = {
    "DIRECT": 10,
    "WARP": 20,
    "BLOCK": 30,
    "CLIENT-DIRECT": 40,
    "CLIENT-DIRECT-V6": 45,
    "OUT-SPOTIFY": 50,
    "OUT-AI": 60,
    "OUT-YOUTUBE": 70,
    "YT-LOCAL-EGRESS": 75,
    "OUT-REDDIT": 80,
}

# Built-in API tags injected/managed by RemnaNode that do not need an explicit outbound in profile JSON
BUILTIN_API_TAGS: frozenset[str] = frozenset({"REMNAWAVE_API", "api"})

# Domain markers used to semantically recognize managed service rules in legacy 1.6.17 configs
SERVICE_DOMAIN_MARKERS: dict[str, tuple[str, ...]] = {
    "spotify": ("spotify.com", "spotifycdn.com", "scdn.co"),
    "ai": ("gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "chatgpt.com", "openai.com"),
    "youtube": ("youtube.com", "googlevideo.com", "youtu.be", "geosite:youtube"),
    "reddit": ("reddit.com", "redd.it", "redditstatic.com", "geosite:reddit"),
}

SERVICE_OUTBOUND_HINTS: dict[str, tuple[str, ...]] = {
    "spotify": ("OUT-SPOTIFY", "SPOTIFY"),
    "ai": ("OUT-AI", "GEMINI"),
    "youtube": ("OUT-YOUTUBE", "YT-LOCAL-EGRESS", "YOUTUBE"),
    "reddit": ("OUT-REDDIT", "REDDIT"),
}


@dataclass(slots=True)
class ServiceRouteOverride:
    """Declarative override for a single managed service slot (e.g. youtube or reddit)."""

    slot: str  # one of SERVICE_SLOT_ORDER
    outbound_tag: str
    domains: tuple[str, ...]
    network: str | None = None
    inbound_tags: tuple[str, ...] | None = None
    outbound_definition: dict[str, Any] | None = None
    remove: bool = False


@dataclass(slots=True)
class CompileReport:
    """Structured result of compiling/migrating an Xray config profile."""

    config: dict[str, Any]
    recognized_slots: dict[str, str] = field(default_factory=dict)  # slot -> outboundTag
    preserved_custom_rules: int = 0
    repaired_violations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "recognized_slots": dict(self.recognized_slots),
            "preserved_custom_rules": self.preserved_custom_rules,
            "repaired_violations": list(self.repaired_violations),
            "warnings": list(self.warnings),
        }


def is_api_rule(rule: dict[str, Any]) -> bool:
    tag = str(rule.get("outboundTag") or "")
    in_tags = rule.get("inboundTag") or []
    return tag in BUILTIN_API_TAGS or any(str(t) in ("REMNAWAVE_API_INBOUND", "api") for t in in_tags)


def is_security_block_rule(rule: dict[str, Any]) -> bool:
    """True for standard Tier 1 BLOCK rules (private/bogon IPs, dangerous ports, bittorrent)."""
    if str(rule.get("outboundTag") or "").upper() != "BLOCK":
        return False
    if rule.get("domain"):
        # Domain-based ad/custom blocks are preserved in custom_rules rather than security_blocks
        return False
    return bool(rule.get("ip") or rule.get("port") or rule.get("protocol"))


_EXTRA_RULE_FILTERS: tuple[str, ...] = ("user", "source", "sourcePort", "attrs")


def _has_extra_filters(rule: dict[str, Any]) -> bool:
    return any(bool(rule.get(k)) for k in _EXTRA_RULE_FILTERS)


def _rule_inbound_scope(rule: dict[str, Any]) -> frozenset[str] | None:
    """Return frozenset of inboundTags, or None when the rule applies globally to all inbounds."""
    raw = rule.get("inboundTag")
    if isinstance(raw, list) and raw:
        return frozenset(str(x) for x in raw)
    return None


def _scopes_overlap(a: frozenset[str] | None, b: frozenset[str] | None) -> bool:
    if a is None or b is None:
        return True
    return bool(a & b)


def is_catchall_v6_rule(rule: dict[str, Any]) -> bool:
    """True for IPv6 catch-all rules (`ip: ["::/0"]` with no domain/port/protocol/user/source filters)."""
    ips = rule.get("ip")
    if not isinstance(ips, list) or [str(x).strip() for x in ips] != ["::/0"]:
        return False
    return not rule.get("domain") and not rule.get("port") and not rule.get("protocol") and not _has_extra_filters(rule)


def is_catchall_default_rule(rule: dict[str, Any]) -> bool:
    """True for universal catch-all rules (`network: "tcp,udp"` without domain/ip/port/protocol/user/source filters)."""
    if rule.get("domain") or rule.get("ip") or rule.get("port") or rule.get("protocol") or _has_extra_filters(rule):
        return False
    net = str(rule.get("network") or "").replace(" ", "").lower()
    return net in ("tcp,udp", "udp,tcp", "")


def detect_service_slot(rule: dict[str, Any]) -> str | None:
    """Semantically classify a routing rule into one of SERVICE_SLOT_ORDER (or None).

    Domain-based BLOCK rules (e.g. ads.youtube.com -> BLOCK) are never classified as managed
    service routes so they cannot evict real service rules.
    """
    tag = str(rule.get("outboundTag") or "").upper()
    if tag == "BLOCK":
        return None
    domains = rule.get("domain")
    if not isinstance(domains, list) or not domains:
        return None
    joined = " ".join(str(d).lower() for d in domains)

    for slot in SERVICE_SLOT_ORDER:
        if any(marker in joined for marker in SERVICE_DOMAIN_MARKERS[slot]):
            return slot
    for slot in SERVICE_SLOT_ORDER:
        if any(hint in tag for hint in SERVICE_OUTBOUND_HINTS[slot]):
            return slot
    return None


def _outbound_sort_key(ob: dict[str, Any], orig_index: int) -> tuple[int, int]:
    tag = str(ob.get("tag") or "")
    if tag in CANONICAL_OUTBOUND_PRIORITY:
        return (CANONICAL_OUTBOUND_PRIORITY[tag], orig_index)
    if tag.startswith("DIRECT-"):
        return (41, orig_index)
    return (100, orig_index)


def _security_rule_sort_key(rule: dict[str, Any], orig_index: int) -> tuple[int, int]:
    # Order inside Tier 1: private IPs -> TCP ports -> UDP ports -> bittorrent -> other
    if rule.get("ip"):
        return (10, orig_index)
    net = str(rule.get("network") or "").lower()
    if rule.get("port") and net == "tcp":
        return (20, orig_index)
    if rule.get("port") and net == "udp":
        return (30, orig_index)
    if rule.get("protocol"):
        return (40, orig_index)
    return (50, orig_index)


def validate_xray_routing(config: dict[str, Any]) -> list[str]:
    """Check all 5 hard routing invariants and return a list of violation messages (empty = valid)."""
    violations: list[str] = []
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list):
        return ["config.outbounds must be a list"]

    seen_tags: set[str] = set()
    for idx, ob in enumerate(outbounds):
        if not isinstance(ob, dict):
            violations.append(f"outbounds[{idx}] is not an object")
            continue
        tag = str(ob.get("tag") or "").strip()
        if not tag:
            violations.append(f"outbounds[{idx}] is missing a non-empty tag")
            continue
        if tag in seen_tags:
            violations.append(f"Duplicate outbound tag '{tag}'")
        seen_tags.add(tag)

    routing = config.get("routing")
    if not isinstance(routing, dict):
        return violations
    rules = routing.get("rules")
    if not isinstance(rules, list):
        return violations

    seen_catchall_v6: list[tuple[int, frozenset[str] | None]] = []
    seen_catchall_default: list[tuple[int, frozenset[str] | None]] = []
    seen_service_or_catchall: list[frozenset[str] | None] = []
    seen_slots: dict[tuple[str, str], list[tuple[int, frozenset[str] | None]]] = {}

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            violations.append(f"routing.rules[{idx}] is not an object")
            continue
        tag = str(rule.get("outboundTag") or "").strip()
        if tag and tag not in seen_tags and tag not in BUILTIN_API_TAGS:
            violations.append(f"routing.rules[{idx}] references missing outboundTag '{tag}'")

        if is_api_rule(rule):
            continue

        scope = _rule_inbound_scope(rule)

        if is_security_block_rule(rule):
            if any(_scopes_overlap(scope, prev_scope) for prev_scope in seen_service_or_catchall):
                violations.append(
                    f"Security BLOCK rule at routing.rules[{idx}] appears after service or catch-all rule"
                )
            continue

        if is_catchall_v6_rule(rule):
            seen_service_or_catchall.append(scope)
            for ca_idx, ca_scope in seen_catchall_default:
                if _scopes_overlap(scope, ca_scope):
                    violations.append(
                        f"IPv6 catch-all rule at routing.rules[{idx}] appears after default catch-all [{ca_idx}]"
                    )
                    break
            seen_catchall_v6.append((idx, scope))
            continue

        if is_catchall_default_rule(rule):
            seen_service_or_catchall.append(scope)
            seen_catchall_default.append((idx, scope))
            continue

        # Domain/service/custom rule
        seen_service_or_catchall.append(scope)
        slot = detect_service_slot(rule)
        if slot is not None:
            slot_key = (slot, tag)
            prior_entries = seen_slots.setdefault(slot_key, [])
            for prev_idx, prev_scope in prior_entries:
                if _scopes_overlap(scope, prev_scope):
                    violations.append(
                        f"Duplicate managed service slot '{slot}' for outboundTag '{tag}' at routing.rules[{idx}] (already at [{prev_idx}])"
                    )
                    break
            prior_entries.append((idx, scope))

        for ca_idx, ca_scope in seen_catchall_default:
            if _scopes_overlap(scope, ca_scope):
                violations.append(
                    f"Unreachable rule at routing.rules[{idx}] (outboundTag='{tag}') appears after default catch-all [{ca_idx}]"
                )
                break
        for ca_idx, ca_scope in seen_catchall_v6:
            if _scopes_overlap(scope, ca_scope):
                violations.append(
                    f"Rule at routing.rules[{idx}] (outboundTag='{tag}') appears after IPv6 catch-all [{ca_idx}] (IPv6 leak risk)"
                )
                break

    return violations


def compile_xray_config(
    raw_config: dict[str, Any],
    *,
    service_overrides: tuple[ServiceRouteOverride, ...] = (),
    domain_strategy: str | None = "AsIs",
    default_inbound_tags: tuple[str, ...] | None = None,
    strict: bool = True,
) -> CompileReport:
    """Semantically parse, migrate (1.6.17 -> 1.6.18), apply service overrides, and compile canonical Xray JSON.

    Never mutates raw_config in place. Raises ValidationError if strict=True and any invariant fails.
    """
    cfg = copy.deepcopy(raw_config)
    pre_violations = validate_xray_routing(cfg)

    outbounds: list[dict[str, Any]] = list(cfg.get("outbounds") or [])
    outbound_by_tag: dict[str, dict[str, Any]] = {
        str(ob.get("tag")): ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")
    }

    # Apply outbound definitions supplied by service overrides (insert or update by tag)
    for ov in service_overrides:
        if ov.outbound_definition and not ov.remove:
            ob_copy = copy.deepcopy(ov.outbound_definition)
            ob_tag = str(ob_copy.get("tag") or ov.outbound_tag).strip()
            ob_copy["tag"] = ob_tag
            if ob_tag in outbound_by_tag:
                outbounds = [ob_copy if str(o.get("tag")) == ob_tag else o for o in outbounds]
            else:
                outbounds.append(ob_copy)
            outbound_by_tag[ob_tag] = ob_copy

    # Sort outbounds deterministically by canonical priority while keeping relative order of custom ones
    sorted_outbounds = [
        ob
        for _, ob in sorted(
            enumerate(outbounds),
            key=lambda pair: _outbound_sort_key(pair[1], pair[0]),
        )
    ]
    cfg["outbounds"] = sorted_outbounds

    routing = dict(cfg.get("routing") or {})
    if domain_strategy:
        routing["domainStrategy"] = domain_strategy

    raw_rules: list[dict[str, Any]] = [
        r for r in (routing.get("rules") or []) if isinstance(r, dict)
    ]

    # Classify existing rules into 5 strict tiers
    tier0_api: list[dict[str, Any]] = []
    tier1_security: list[dict[str, Any]] = []
    tier2_services: dict[str, dict[str, Any]] = {}
    tier3_custom: list[dict[str, Any]] = []
    tier4_v6: list[dict[str, Any]] = []
    tier4_default: list[dict[str, Any]] = []
    compile_warnings: list[str] = []

    # Only infer default_inbound_tags if ALL non-API rules share the exact same non-empty inboundTag set.
    inferred_inbounds: tuple[str, ...] | None = default_inbound_tags
    if inferred_inbounds is None:
        non_api_scopes = [_rule_inbound_scope(r) for r in raw_rules if not is_api_rule(r)]
        if non_api_scopes and all(s is not None for s in non_api_scopes) and len(set(non_api_scopes)) == 1:
            only_scope = non_api_scopes[0]
            assert only_scope is not None
            inferred_inbounds = tuple(sorted(only_scope))

    for rule in raw_rules:
        if is_api_rule(rule):
            tier0_api.append(rule)
        elif is_security_block_rule(rule):
            tier1_security.append(rule)
        elif is_catchall_v6_rule(rule):
            tier4_v6.append(rule)
        elif is_catchall_default_rule(rule):
            tier4_default.append(rule)
        else:
            slot = detect_service_slot(rule)
            if slot is not None:
                if slot not in tier2_services:
                    tier2_services[slot] = rule
                else:
                    existing = tier2_services[slot]
                    same_target = (
                        str(existing.get("outboundTag") or "") == str(rule.get("outboundTag") or "")
                        and _rule_inbound_scope(existing) == _rule_inbound_scope(rule)
                    )
                    if not same_target:
                        # Preserve distinct secondary rule (e.g. separate OpenAI vs Gemini or per-inbound)
                        # in Tier 3 custom_rules instead of silently dropping it.
                        tier3_custom.append(rule)
                        compile_warnings.append(
                            f"Preserved secondary '{slot}' rule (outboundTag={rule.get('outboundTag')}) in custom_rules"
                        )
            else:
                tier3_custom.append(rule)

    # Apply declarative service slot overrides
    for ov in service_overrides:
        if ov.slot not in SERVICE_SLOT_ORDER:
            raise ValidationError(f"Unknown managed service slot '{ov.slot}' (expected one of {SERVICE_SLOT_ORDER})")
        if ov.remove:
            tier2_services.pop(ov.slot, None)
            continue

        prev_rule = tier2_services.get(ov.slot, {})
        new_rule: dict[str, Any] = {
            "type": "field",
            "domain": list(ov.domains),
            "outboundTag": ov.outbound_tag,
        }
        if ov.network:
            new_rule["network"] = ov.network
        elif prev_rule.get("network"):
            new_rule["network"] = prev_rule["network"]

        effective_inbounds = ov.inbound_tags
        if effective_inbounds is None:
            if isinstance(prev_rule.get("inboundTag"), list) and prev_rule["inboundTag"]:
                effective_inbounds = tuple(str(x) for x in prev_rule["inboundTag"])
            elif inferred_inbounds:
                effective_inbounds = inferred_inbounds
        if effective_inbounds:
            new_rule["inboundTag"] = list(effective_inbounds)

        tier2_services[ov.slot] = new_rule

    # Assemble canonical rules across the 5 tiers
    tier1_sorted = [
        r
        for _, r in sorted(
            enumerate(tier1_security),
            key=lambda pair: _security_rule_sort_key(pair[1], pair[0]),
        )
    ]
    tier2_ordered = [tier2_services[slot] for slot in SERVICE_SLOT_ORDER if slot in tier2_services]
    compiled_rules = tier0_api + tier1_sorted + tier2_ordered + tier3_custom + tier4_v6 + tier4_default

    routing["rules"] = compiled_rules
    cfg["routing"] = routing

    post_violations = validate_xray_routing(cfg)
    if post_violations and strict:
        raise ValidationError(
            "Compiled Xray routing failed invariant validation: " + "; ".join(post_violations)
        )

    recognized = {slot: str(rule.get("outboundTag") or "") for slot, rule in tier2_services.items()}
    return CompileReport(
        config=cfg,
        recognized_slots=recognized,
        preserved_custom_rules=len(tier3_custom),
        repaired_violations=[v for v in pre_violations if v not in post_violations],
        warnings=compile_warnings + post_violations,
    )
