#!/usr/bin/env python3
"""Generate the CONTRACT §27 management surface for the C++ SDK.

Reads ``management-registry.json`` (every management operation in every namespace,
maintained in ``ilpanich/axiam`` and vendored here) plus ``openapi.json``, and writes:

- ``include/axiam/management_models.hpp`` — one struct or enum per request and response
  type, with ``from_json``/``to_json`` free functions ADL-found by nlohmann;
- ``include/axiam/management.hpp`` — every namespace handle and the ``management()``
  accessor;
- ``src/management_models.cpp`` / ``src/management_ops.cpp`` — the implementations;
- ``tests/test_management_generated.cpp`` — one conformance case per operation.

Run with ``--check`` to verify the committed output is current; that is what CI runs.

**C++ gets namespace HANDLES, not C's flat symbols.** §27.3's per-language table is
explicit — its C++ row reads ``client.service_accounts().rotate_secret(id)`` — and the
sentence beneath it grants the flat accommodation to C alone ("C has no handle to hang
operations on"). C++ has one, so it uses it.

The two languages otherwise share a shape, and the difference is worth naming: C's
optional fields need a companion ``has_`` flag because a ``long`` cannot represent
"absent", while here ``std::optional<T>`` says it directly; C needs a ``_free()`` per
model, while here the destructor is the compiler's problem.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REGISTRY: dict[str, Any] = json.loads((ROOT / "management-registry.json").read_text())
SPEC: dict[str, Any] = json.loads((ROOT / "openapi.json").read_text())
SCHEMAS: dict[str, Any] = SPEC["components"]["schemas"]

# Counted from the vendored registry, never written as a literal. Every prose
# mention of the surface's size below interpolates these: a re-vendor that adds
# an operation must not leave the generated headers documenting the old number,
# and a literal is a number nobody remembers to change (this file said "147"
# through two re-vendors that took the real count to 155).
NS_COUNT: int = len(REGISTRY["namespaces"])
OP_COUNT: int = sum(len(ns["operations"]) for ns in REGISTRY["namespaces"].values())

# §27.4 rule 3: `{org_id}` always defaults from the client. `{tenant_id}`
# defaults from the client only where it names the *context*; in `tenants` and
# the signing-CA routes it names the object being acted on.
#
# Contract 1.58 adds three more context namespaces: `directory` (§30), `saml` (§29) and
# `ssf` (§32) all live under `/api/v1/tenants/{tenant_id}/...` where the tenant is the
# one the client is pointed at, so it defaults exactly like `email_config`. (`scim_targets`
# (§31) carries no tenant path parameter at all.)
IMPLICIT_TENANT_NAMESPACES = {"email_config", "settings", "webauthn_policy",
                              "directory", "saml", "ssf"}

# Schema names that would collide with a type this SDK already declares. The models sit
# in `axiam::management` alongside the hand-written core, so a collision is possible --
# `Scope` was one, and is why `CallScope` is spelled the way it is. RESERVED_TYPES in
# model_type() turns a future collision into a build failure rather than a silent
# redefinition; this map is where the rename goes when one happens.
RENAMED_SCHEMAS: dict[str, str] = {}

# CONTRACT.md §31.2: the `auth` and `scope` unions of a SCIM target are tagged on `type`,
# and "an unknown `type` MUST decode without failing and MUST NOT be sent". Every
# discriminated union here already DECODES an unknown tag (the tag plus the raw object);
# these two are request-side as well, so their to_json() additionally refuses -- locally,
# before any request -- a tag that is not one of the spec's arms, and always writes the
# tag member itself so a value built as `{type = "bearer"}` with no raw text still says
# which arm it is.
OPEN_UNIONS = {"ScimTargetAuth", "ScimTargetScope"}

# Members where an explicit JSON `null` is a different statement from an absent
# member (§27.4 rule 5, "null is not absent"). §30.2 names two on a request:
# `UpdateDirectoryConfig.group_base_dn` / `.group_filter`, where `null` CLEARS the
# stored value and absence keeps it. A name list rather than a schema rule,
# because the export spells every optional member `["string", "null"]` and cannot
# say which ones `null` clears.
#
# Generated as `std::optional<std::optional<T>>`: disengaged omits the key; engaged
# with an inner `std::nullopt` sends (or, decoding, records) `null`.
EXPLICIT_NULL_FIELDS: set[tuple[str, str]] = {
    ("UpdateDirectoryConfig", "group_base_dn"),
    ("UpdateDirectoryConfig", "group_filter"),
    # §29.8 test 8 asks the same of a RESPONSE: SamlIdpInfo's two credential ids
    # are null when the slot is empty, and that null must stay distinct from an
    # absent member, so a server that stopped sending the member is noticed.
    ("SamlIdpInfo", "active_credential_id"),
    ("SamlIdpInfo", "next_credential_id"),
    # §27.15 note 8 (contract 1.60): on `federation.update_config` each of these ten
    # is CLEARED by an explicit `null` and left unchanged when omitted. The body's
    # other members cannot be cleared (the server reads their `null` as absent), so
    # they stay plain optionals that are only ever omitted.
    *(("UpdateFederationConfigRequest", wire) for wire in (
        "metadata_url", "idp_signing_cert_pem", "idp_metadata_signing_cert_pem",
        "provider_slug", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
        "apple_team_id", "apple_key_id", "button_icon",
    )),
}

# Required RESPONSE members a server older than the field does not send, where the
# contract names the value an absent member reads as. Declared as the plain type with
# that default, decoded leniently (absent or `null` keeps the default), so a caller
# never has to tell "older server" from "off". §27.15 note 6 (contract 1.60):
# `FederationConfigResponse.allow_sha1_signatures` "decodes as `false`" when absent.
ABSENT_DEFAULTS: dict[tuple[str, str], str] = {
    ("FederationConfigResponse", "allow_sha1_signatures"): "false",
    # Contract 1.75: a server up to 1.7.1 sends none of these.
    ("FederationConfigResponse", "manages_accounts"): "false",
    ("TokenExchangeTrustResponse", "allowed_client_ids"): "{}",
    ("TokenExchangeTrustResponse", "single_use"): "false",
    # Contract 1.77 (§27.19): every new response member is optional to a decoder.
    ("FederationConfigResponse", "enforce_idp_issuer"): "false",
    ("FederationConfigResponse", "extra_acs_urls"): "{}",
    ("FederationConfigResponse", "shared_callback_url"): "false",
    ("FederationConfigResponse", "shared_callback_url_available"): "false",
    ("FederationCallbackUrlsResponse", "provider_spa_callback_urls"): "{}",
    ("RequestAuditHealth", "anonymous_dropped"): "0",
}

# Call-site documentation the contract makes an SDK repeat (§29.3, §30.3, §31.3,
# §32.2), appended to the generated operation's Doxygen block. Keyed by the
# registry's namespace-qualified operation name.
CALL_SITE_NOTES: dict[str, str] = {
    "privacy.download_export": (
        "The download link works once, so this call is never retried (§16): store the result, and "
        "request a new export if the answer was lost."),
    "tenants.export_audit": (
        "The whole audit trail is held in memory; for a very large one, make the request directly "
        "and stream it to disk."),
    "directory.set": (
        "**Moving the connection requires the secret again** (§30.3 rule 2): a `set` "
        "that changes `url`, `start_tls`, `bind_dn` or `trust_anchors_pem` without "
        "`bind_secret` is refused `400` and changes nothing. The SDK holds no copy of "
        "the secret and cannot re-send one for you. `bind_secret` is required while the "
        "tenant has no configuration; otherwise absent keeps the stored secret. Every "
        "other optional member left out is **reset to its default** (start from "
        "`DirectoryConfig::to_input()`). An enabled directory and an effective "
        "`opaque_mode = required` never coexist (`409`); without the deployment's "
        "directory key a write carrying a secret is `503`."
    ),
    "directory.update": (
        "**Moving the connection requires the secret again** (§30.3 rule 2): an "
        "`update` that changes `url`, `start_tls`, `bind_dn` or `trust_anchors_pem` "
        "without `bind_secret` is refused `400` and changes nothing; the SDK holds no "
        "copy of the secret to re-send. A member left `std::nullopt` is not sent and "
        "stays as stored; `group_base_dn` / `group_filter` engaged with an inner "
        "`std::nullopt` are sent as `null` and clear the value. An enabled directory "
        "and an effective `opaque_mode = required` never coexist (`409`)."
    ),
    "directory.delete": (
        "**Deleting stops the directory, and only that** (§30.3 rule 5): directory "
        "accounts can no longer sign in with a password -- there is no fallback to a "
        "local hash -- and the sync stops. Sessions, refresh tokens and passkeys those "
        "accounts already hold keep working until they expire or the accounts are "
        "deactivated. There is no unlink: a linked account stays a directory account."
    ),
    "directory.link_account": (
        "**Signs the account's owner out everywhere** (§30.3 rule 6): linking deletes "
        "the account's WebAuthn credentials and federation links, revokes its `User` "
        "certificates, all its sessions and its OAuth2 refresh tokens (TOTP is kept). "
        "The entry is found by the account's own username; a repeat on an "
        "already-linked account answers `was_already_linked` and repeats the "
        "revocations."
    ),
    "saml.create_service_provider": (
        "`sp_signing_cert_pem` must be RSA (2048 bits or more) or ECDSA on P-256, P-384 "
        "or P-521; an **ECDSA certificate verifies HTTP-POST requests only** -- the "
        "HTTP-Redirect binding is RSA-only (§29.3 rule 2). `encrypt_assertions: true` is "
        "refused while encryption is unimplemented. `entity_id` is unique per tenant "
        "(`409`) and immutable once created."
    ),
    "saml.update_service_provider": (
        "An omitted member takes its **default**, not its stored value: `enabled` and "
        "`sign_responses` default to `true`, `name_id_format` to `persistent`, the other "
        "flags to `false`, certificates and `slo_url` / `slo_binding` to null, the lists "
        "to empty (§29.2). Start from `get_service_provider` "
        "(`SamlServiceProvider::to_input()`). `entity_id` is immutable: changing it is "
        "`400` -- register a new service provider instead (§29.3 rule 3). An ECDSA "
        "`sp_signing_cert_pem` verifies HTTP-POST requests only; HTTP-Redirect is "
        "RSA-only."
    ),
    "saml.delete_service_provider": (
        "Ends no session: users already signed in to the SP stay signed in there until "
        "their SP session ends (§29.3 rule 5)."
    ),
    "saml.parse_sp_metadata": (
        "**Parses and stores nothing** (§29.3 rule 6): the result is a draft to review "
        "and pass to `create_service_provider`. Exactly one of `metadata_xml` and "
        "`metadata_url` must be set (`ParseSamlSpMetadata::from_url()` / `from_xml()`); "
        "both or neither is refused locally with `std::invalid_argument`, before any "
        "request. The metadata's own signature is not evaluated. `503` in a server built "
        "without SAML."
    ),
    "saml.issue_idp_credential": (
        "Generates an RSA-4096 key on the server, which takes seconds; the key is never "
        "returned. An occupied slot is `409` (§29.3 rule 7)."
    ),
    "saml.promote_idp_credential": (
        "`credential_id` must be the tenant's current `next` credential; in one "
        "transaction the old `active` is retired -- its key destroyed -- and `next` "
        "becomes `active` (§29.3 rule 7)."
    ),
    "saml.retire_idp_credential": (
        "**Retiring the `active` credential with no successor stops SAML sign-on for the "
        "whole tenant at once** (§29.3 rule 7) -- it is the incident response to a leaked "
        "key. The key is destroyed. The safe rotation is: issue into `next`, wait until "
        "every SP has refreshed the metadata, then promote."
    ),
    "ssf.update_stream": (
        "**The three meanings of `events_requested` on an update** (§32.2, contract 1.62): "
        "*absent* (`std::nullopt`) **resets** the stream to every event of "
        "`events_allowed`, widening a narrowing the receiver made; **`{}`** is stored as "
        "the receiver's \"none\" -- it does not widen, and the stream carries nothing; a "
        "list of event types is stored as given and refused `400` if any is outside "
        "`events_allowed`. A raw API client is bound by the same meaning. "
        "**Every other omitted optional member takes its default on an update** -- "
        "`description`, `endpoint_url` and `status_reason` null, `subject_format` "
        "`iss_sub`, `status` `enabled`, `clear_authorization_header` false -- "
        "**except `authorization_header`, which absent keeps the stored one**, unless the "
        "update moves `endpoint_url` to another scheme, host or port while a header is "
        "stored: then it must carry `authorization_header` again or "
        "`clear_authorization_header: true`, else `400` (§32.3 rule 5). Build the body "
        "with the change-taking form `SsfStream::to_input(const SsfStreamChanges&)`, which "
        "sends the `events_requested` and the `expected_updated_at` it read and cuts "
        "`events_requested` to a lowered `events_allowed`; the plain `to_input()` sends "
        "them as read and leaves that cut to you. An update overtaken by a write since the "
        "read -- the receiver's included -- is `409`, never retried: read the stream again."
    ),
    "scim_targets.create": (
        "`credential` is required here (§31.3 rule 2). It is write-only: no response "
        "ever carries it, and the SDK keeps no copy. **The credential is bound to its "
        "URL** (§31.3 rule 2, D-57): a later `update` that changes `base_url` of a bearer "
        "target, `auth.token_url` or `base_url` of a client-credentials target, or "
        "`auth.type`, must carry `credential` again or is refused `400` and changes "
        "nothing -- a kept credential sent to a new host would be handed to whoever runs "
        "it. Keep the credential where you can supply it again; the SDK holds no copy."
    ),
    "scim_targets.update": (
        "**The credential is bound to its URL** (§31.3 rule 2): absent `credential` keeps "
        "the stored one -- except that changing `base_url` of a bearer target, "
        "`auth.token_url` or `base_url` of a client-credentials target, or `auth.type`, "
        "without `credential` in the same write is refused `400` and changes nothing. The "
        "SDK holds no credential to re-send. Every other member left out takes its default "
        "(start from `ScimTargetResponse::to_input()`). An update overtaken by another "
        "administrator's write is `409` (§31.3 rule 4): reload, then retry yourself."
    ),
    "scim_targets.delete": (
        "**Deprovisions nothing downstream** (§31.3 rule 8): the users and groups AXIAM "
        "created in the service provider stay there, and AXIAM no longer knows them. To "
        "remove them, set `deprovision` to `delete`, let AXIAM push, and only then delete "
        "the target."
    ),
    "scim_targets.reconcile": (
        "Starts a reconciliation in the background and answers `202`; its outcome is on "
        "the target's `state` (§31.3 rule 7). `409` while a run holds the claim, within "
        "five minutes of the last one, or for a disabled target."
    ),
}

# Local checks a generated operation runs before any I/O: the name of a function
# in src/management_checks.hpp taking the request body.
PRECHECKS: dict[str, str] = {
    "saml.parse_sp_metadata": "parse_sp_metadata_exactly_one",
    # §5.2.3 rule 1: an empty tenant_scope is refused, not dropped -- without the
    # member the server assigns the role for every tenant.
    "roles.assign_to_user": "tenant_scope_not_empty",
    "roles.assign_to_group": "tenant_scope_not_empty",
    "roles.assign_to_service_account": "tenant_scope_not_empty",
}

# Statements that make the generated conformance case's default body pass its
# PRECHECK (the defaulted body every other case sends would be refused locally).
PRECHECK_TEST_SETUP: dict[str, list[str]] = {
    "saml.parse_sp_metadata": ['body.metadata_url = "https://sp.example.com/metadata";'],
}

# CONTRACT.md §29.8 test 1, §30.8 test 4, §31.8 test 3 and §32.8 test 1 (contract
# 1.59 R-27): these inputs "cannot be built without" their required members. C++
# has the compile-time check, so it is one: a constructor taking every required
# member, in the order the spec's `required` list names them, and no public default
# constructor. Decoding goes through an nlohmann `adl_serializer` specialization
# that calls the constructor; a model embedding one BY VALUE (SamlSpMetadataDraft's
# `service_provider`) is a friend, so it can still be default-constructed and filled.
# Keyed by spec name; the value is the required test that asks for it.
REQUIRED_CTOR: dict[str, str] = {
    "SamlServiceProviderInput": "\u00a729.8 test 1",
    "SetDirectoryConfig": "\u00a730.8 test 4",
    "ScimTargetInput": "\u00a731.8 test 3",
    "SsfStreamInput": "\u00a732.8 test 1",
    # Contract 1.62, section 36.8 test 3: "the replace types cannot be built without their
    # required members". The three network PUT bodies are full-body and version-conditional
    # (section 27.4 rule 5), so a body built without its `version` is a bug the type refuses.
    "ReplaceNetworkSegmentRequest": "\u00a736.8 test 3",
    "ReplaceNetworkReplyProfileRequest": "\u00a736.8 test 3",
    "ReplaceNetworkPolicyRequest": "\u00a736.8 test 3",
    # Contract 1.76: the template PUT replaces all three texts.
    "SetEmailTemplateRequest": "\u00a727.18",
}


def ctor_basis(name: str) -> str:
    """Which contract revision asked for this REQUIRED_CTOR input."""
    if REQUIRED_CTOR[name].startswith("\u00a727"):
        return "contract 1.76"
    return "contract 1.62" if REQUIRED_CTOR[name].startswith("\u00a736") else "contract 1.59 R-27"


# Models that are not in the spec: value types the SDK declares for its own composed forms.
# Declared at the end of management_models.hpp (after every spec struct they refer to) and
# forward-declared with the rest, so a generated struct may name them in a member signature.
HAND_WRITTEN_MODELS = ["SsfStreamChanges"]

HAND_WRITTEN_MODELS_TEXT: list[str] = [
    "/// The changes the change-taking form `SsfStream::to_input(const SsfStreamChanges&)` applies over",
    "/// a read (CONTRACT.md §32.2, contract 1.62). Every member is optional: a disengaged member",
    "/// leaves what was read as it is.",
    "///",
    "/// A member that can be \"none\" is a doubly optional value: disengaged is \"no change\", and",
    "/// engaged-with-`std::nullopt` is an assigned null, which sets it to none -- the key is omitted",
    "/// from the body and `null` is never sent (§27.11 rule 5; on an update an omitted member takes its",
    "/// default, which for these is null).",
    "struct SsfStreamChanges {",
    "    /// A new `receiver_client_id`.",
    "    std::optional<std::string> receiver_client_id = std::nullopt;",
    "    /// A new `audience`.",
    "    std::optional<std::string> audience = std::nullopt;",
    "    /// A new `delivery_method`.",
    "    std::optional<SsfDeliveryMethod> delivery_method = std::nullopt;",
    "    /// A new `events_allowed`. **Lowering the ceiling cuts `events_requested`** to it unless",
    "    /// `events_requested` is named below: the entries of the read list that are in the new",
    "    /// ceiling, in their order.",
    "    std::optional<std::vector<SsfEventType>> events_allowed = std::nullopt;",
    "    /// A new `events_requested`, sent as given (`{}` is sent as `[]`, the receiver's \"none\"):",
    "    /// the server judges it, and refuses `400` one outside `events_allowed`.",
    "    std::optional<std::vector<SsfEventType>> events_requested = std::nullopt;",
    "    /// A new `description`; engaged with `std::nullopt` clears it.",
    "    std::optional<std::optional<std::string>> description = std::nullopt;",
    "    /// A new `endpoint_url`; engaged with `std::nullopt` clears it.",
    "    std::optional<std::optional<std::string>> endpoint_url = std::nullopt;",
    "    /// A new `status`.",
    "    std::optional<SsfStreamStatus> status = std::nullopt;",
    "    /// A new `status_reason`; engaged with `std::nullopt` clears it.",
    "    std::optional<std::optional<std::string>> status_reason = std::nullopt;",
    "    /// A new `subject_format`.",
    "    std::optional<SsfSubjectFormat> subject_format = std::nullopt;",
    "    /// The `authorization_header` to send (write-only; no read carries one, so absent keeps the",
    "    /// stored one).",
    "    std::optional<Sensitive<std::string>> authorization_header = std::nullopt;",
    "    /// Remove the stored header. Refused by the server together with `authorization_header`.",
    "    std::optional<bool> clear_authorization_header = std::nullopt;",
    "    /// The `expected_updated_at` to send instead of the read's `updated_at`; engaged with",
    "    /// `std::nullopt` is \"none\" (an unconditional replacement): the key is omitted and `null`",
    "    /// is never sent.",
    "    std::optional<std::optional<std::string>> expected_updated_at = std::nullopt;",
    "};",
    "",
]


def required_ctor_fields(name: str) -> list[dict[str, Any]]:
    """The required members of a REQUIRED_CTOR model, in the spec's `required` order."""
    fields, _ = fields_of(name, sensitive_map().get(name, set()))
    by_wire = {f["wire"]: f for f in fields}
    order = (SCHEMAS.get(name) or {}).get("required") or []
    out = [by_wire[w] for w in order if w in by_wire and by_wire[w]["required"]]
    missing = [f["wire"] for f in fields if f["required"] and f not in out]
    if missing:
        raise SystemExit(f"{name}: required members {missing} are not in the spec's list")
    return out


def required_ctor_embedders(rendered: str) -> list[str]:
    """Models that hold the REQUIRED_CTOR model ``rendered`` by value (not optional)."""
    return sorted(other for _, other, fields in modelled()
                  if any(f["kind"] == "model" and f["ref"] == rendered and f["required"]
                         for f in fields))


def ctor_param(f: dict[str, Any]) -> str:
    return f"{f['decl']} {f['name']}"


# Hand-written members declared inside a generated model (defined in
# src/management_helpers.cpp): the read-modify-write helpers §27.4 rule 5
# recommends and the factories that make a §29/§31 body hard to get wrong.
MODEL_MEMBERS: dict[str, list[tuple[str, str]]] = {
    "NetworkReplyProfile": [
        ("The wire text of `termination_action` as the server sent it, kept beside the open "
         "enum so a refusal can quote a value this SDK decoded as `Unknown` (contract 1.64, "
         "§27.6.2 item 4). Informational: it is never sent.",
         "std::optional<std::string> termination_action_wire = std::nullopt;"),
        ("The wire text of `service_type` as the server sent it (absent when the member is "
         "absent or `null`); see `termination_action_wire`.",
         "std::optional<std::string> service_type_wire = std::nullopt;"),
    ],
    "DirectoryConfig": [(
        "The replacement body for `directory.set` holding every member of this read "
        "-- the read-modify-write form (§27.4 rule 5). `bind_secret` is absent: no "
        "read carries it, and absent keeps the stored one (§30.2).",
        "SetDirectoryConfig to_input() const;",
    )],
    "ParseSamlSpMetadata": [
        ("`{ \"metadata_url\": url }` -- the server fetches the document once, through "
         "its SSRF guard (§29.3 rule 6).",
         "static ParseSamlSpMetadata from_url(std::string url);"),
        ("`{ \"metadata_xml\": xml }` -- a metadata document of at most 512 KiB.",
         "static ParseSamlSpMetadata from_xml(std::string xml);"),
    ],
    "SamlServiceProvider": [(
        "The replacement body for `saml.update_service_provider` holding every member of "
        "this read -- the read-modify-write form §29.2 recommends, since an omitted "
        "member takes its DEFAULT on an update.",
        "SamlServiceProviderInput to_input() const;",
    )],
    "SsfStream": [
        ("The PLAIN converter: the replacement body for `ssf.update_stream` holding every "
         "member of this read. `authorization_header` is absent: no read carries it, and "
         "absent keeps the stored one -- unless the update moves the endpoint (§32.3 rule "
         "5). `expected_updated_at` is this read's `updated_at`, verbatim (the server's "
         "own string, §32.2), so an update overtaken by a later write is a `409`, and "
         "`events_requested` is the one this read carried (an empty list stays empty, "
         "never omitted: omitting it would widen the stream to every allowed event).\n\n"
         "**The caller's duty (§32.2, contract 1.62).** This converter cannot know that "
         "you are about to lower `events_allowed`, so **cutting `events_requested` to the "
         "new `events_allowed` is yours** wherever you edit the result: a requested list "
         "left outside the new ceiling is `400`, and one reset to `std::nullopt` "
         "*resets* the stream to every allowed event (the three meanings of "
         "`events_requested` are on `SsfStreamApi::update_stream`), and an update built "
         "from a stale read is `409`. Use the change-taking overload below and the cut is "
         "made for you.",
         "SsfStreamInput to_input() const;"),
        ("**The change-taking form** (§32.2, contract 1.62): this read with `changes` "
         "applied, as the replacement body for `ssf.update_stream`. It sends the "
         "`events_requested` and the `expected_updated_at` **as read** (the server's own "
         "string; an empty list stays an empty list) and, when `changes` lowers "
         "`events_allowed` without naming `events_requested`, **cuts `events_requested` to "
         "the new `events_allowed`** (the entries of the read list that are in the new "
         "ceiling, in their order). An `events_requested` named in `changes` is sent as "
         "given: the server judges it. An `expected_updated_at` assigned `std::nullopt` in "
         "`changes` is \"none\": the key is omitted and `null` is never sent. "
         "`authorization_header` stays absent unless `changes` sets it.",
         "SsfStreamInput to_input(const SsfStreamChanges& changes) const;"),
    ],
    "ScimTargetResponse": [(
        "The replacement body for `scim_targets.update` holding every member of this "
        "read. `credential` is absent: no read carries it, and absent keeps the stored "
        "one -- unless the update moves the URL (§31.3 rule 2). `expected_updated_at` is "
        "this read's `updated_at`, so the update is refused `409` if another write landed "
        "since (§31.3 rule 4, contract 1.60); reset it to send an unconditional replacement.",
        "ScimTargetInput to_input() const;",
    )],
    "ScimTargetAuth": [
        ("`{ \"type\": \"bearer\" }` -- the credential is a static bearer token.",
         "static ScimTargetAuth bearer();"),
        ("`{ \"type\": \"oauth2_client_credentials\", \"token_url\", \"client_id\", "
         "\"scope\"? }` -- the credential is the OAuth2 client secret.",
         "static ScimTargetAuth oauth2_client_credentials(std::string token_url, "
         "std::string client_id, std::optional<std::string> scope = std::nullopt);"),
    ],
    "ScimTargetScope": [
        ("`{ \"type\": \"all_users\" }` -- every user of the tenant.",
         "static ScimTargetScope all_users();"),
        ("`{ \"type\": \"groups\", \"group_ids\": [...] }` -- users who are direct "
         "members of any listed group.",
         "static ScimTargetScope groups(std::vector<std::string> group_ids);"),
    ],
}

# Members no RESPONSE may surface (§29.5, §30.2, §31.2, §32.5). The structs declare
# none of them and keep no unknown member, so only a union's raw object could carry
# one through; an OPEN_UNIONS decoder strips them from it.
RESPONSE_SECRET_MEMBERS = ("credential", "bind_secret", "authorization_header", "private_key_pem")

EXAMPLE_UUID = "11111111-1111-4111-8111-111111111111"

# Deliberately different from EXAMPLE_UUID and from the fixture client's own scope, so a
# §27.4 rule 3 assertion can tell an override that took effect from one that was ignored.
OTHER_ORG = "22222222-2222-4222-8222-222222222222"
OTHER_TENANT = "33333333-3333-4333-8333-333333333333"
EXAMPLE_TIME = "2026-08-26T00:00:00Z"


# ---------------------------------------------------------------------------
# Naming
# ---------------------------------------------------------------------------


def pascal(text: str) -> str:
    """``service_accounts`` -> ``ServiceAccounts``; already-Pascal input is kept.

    Deliberately does NOT normalise initialisms, so every generated type name can be
    grepped straight out of ``openapi.json``.
    """
    if "_" not in text and "-" not in text and text[:1].isupper():
        return RENAMED_SCHEMAS.get(text, text)
    parts = [p for p in text.replace("-", "_").replace(" ", "_").split("_") if p]
    joined = "".join(p[0].upper() + p[1:] for p in parts)
    return RENAMED_SCHEMAS.get(joined, joined)


def camel(text: str) -> str:
    """``service_accounts`` -> ``serviceAccounts``.

    Unused by the C++ emitters, which are snake_case throughout; kept because the
    generated tests name operations in the registry's own vocabulary.
    """
    out = pascal(text)
    return out[0].lower() + out[1:] if out else out


def snake(text: str) -> str:
    """``ServiceAccounts`` -> ``service_accounts``; already-snake input is kept."""
    out: list[str] = []
    for i, ch in enumerate(text):
        boundary = not text[i - 1].isupper() or (i + 1 < len(text) and text[i + 1].islower())
        if ch.isupper() and i and boundary:
            out.append("_")
        out.append(ch.lower())
    return "".join(out).replace("-", "_").replace("__", "_")


def wrap(text: str, width: int = 76) -> list[str]:
    """Reflow ``text`` into paragraph-preserving lines."""
    out: list[str] = []
    for para in str(text).strip().split("\n\n"):
        words = para.split()
        if not words:
            continue
        line = ""
        for word in words:
            if line and len(line) + 1 + len(word) > width:
                out.append(line)
                line = word
            else:
                line = f"{line} {word}" if line else word
        if line:
            out.append(line)
        out.append("")
    while out and out[-1] == "":
        out.pop()
    return out


def escape(text: str) -> str:
    """Make an ``openapi.json`` description safe to paste into a C++ comment.

    ``*/`` closes a block comment, so a description carrying one would spill the rest of
    itself into code. Both ``*/`` and ``/*`` are neutralised. The emitters here use
    ``//`` and ``///``, where neither can do harm -- this keeps that true if one ever
    moves to a block comment.
    """
    out = " ".join(str(text).split())
    return out.replace("*/", "* /").replace("/*", "/ *")


def resolve_ref(schema: Any) -> Any:
    """Follow ``$ref`` chains to the schema they name."""
    node = schema
    while isinstance(node, dict) and "$ref" in node:
        node = SCHEMAS.get(node["$ref"].split("/")[-1], {})
    return node


def nullable_ref(schema: Any) -> str | None:
    """``{oneOf: [{type: null}, {$ref: X}]}`` -- utoipa's optional-enum shape."""
    variants = schema.get("oneOf") if isinstance(schema, dict) else None
    if not isinstance(variants, list) or len(variants) != 2:
        return None
    nulls = [v for v in variants if v.get("type") == "null"]
    refs = [v for v in variants if "$ref" in v]
    return refs[0]["$ref"].split("/")[-1] if len(nulls) == 1 and len(refs) == 1 else None


def flatten(name: str) -> tuple[dict[str, Any], set[str], str | None]:
    """Properties, required set and description of ``name``, ``allOf`` resolved."""
    props: dict[str, Any] = {}
    required: set[str] = set()

    def absorb(node: Any) -> None:
        """Merge one ``allOf`` member's properties into the accumulator."""
        resolved = resolve_ref(node) if "$ref" in node else node
        props.update(resolved.get("properties") or {})
        required.update(resolved.get("required") or [])
        for sub in resolved.get("allOf") or []:
            absorb(sub)

    schema = SCHEMAS.get(name, {})
    absorb(schema)
    return props, required, schema.get("description")


def discriminated(schema: Any) -> tuple[str, list[tuple[str, Any]]] | None:
    """Detect an internally-tagged union and return ``(tag, [(value, payload)])``."""
    variants = schema.get("oneOf")
    if not isinstance(variants, list) or len(variants) < 2:
        return None
    tag: str | None = None
    arms: list[tuple[str, Any]] = []
    for variant in variants:
        parts = variant.get("allOf") or [variant]
        value: str | None = None
        payload: Any = None
        leftovers: dict[str, Any] = {"type": "object", "properties": {}, "required": []}
        for part in parts:
            if "$ref" in part:
                payload = part
                continue
            for pname, pschema in (part.get("properties") or {}).items():
                enum = pschema.get("enum")
                if pschema.get("type") == "string" and isinstance(enum, list) and len(enum) == 1:
                    if tag and tag != pname:
                        return None
                    tag = pname
                    value = enum[0]
                else:
                    leftovers["properties"][pname] = pschema
                    if pname in (part.get("required") or []):
                        leftovers["required"].append(pname)
        if value is None:
            return None
        arms.append((value, payload if payload is not None else leftovers))
    return (tag or "", arms)


def externally_tagged(schema: Any) -> list[tuple[str, Any]] | None:
    """Detect ``{oneOf: [{type: object, required: [k], properties: {k: T}}, ...]}`` --
    an EXTERNALLY TAGGED union with no shared discriminator field. Each variant's own
    (single) PROPERTY NAME is the tag, e.g. ``{"dns": "..."}`` / ``{"ip": "..."}`` for
    ``SubjectAltName`` (contract 1.51, S-7). Distinct from ``discriminated()``, which
    looks for a shared field carrying a single-value enum -- that shape has no such
    field at all, so ``discriminated()`` returns ``None`` for it and, left unhandled,
    ``flatten()`` finds no top-level ``properties`` on a bare ``oneOf`` and reports
    zero fields. ``modelled()`` then skips the schema as if it had none, so nothing
    named ``SubjectAltName`` is ever DEFINED even though ``CreateCertificateRequest``
    references it in a `std::vector<SubjectAltName>` member -- an incomplete-type
    compile failure, not merely a wrong-shaped one. (Every generator that has ported
    this contract version got this pair wrong once; this is the C++ fix.)

    Returns ``[(key, property_schema), ...]``, one entry per variant in spec order, or
    ``None`` when the schema is not this exact shape.
    """
    variants = schema.get("oneOf") if isinstance(schema, dict) else None
    if not isinstance(variants, list) or len(variants) < 2:
        return None
    arms: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for variant in variants:
        if not isinstance(variant, dict) or variant.get("type") != "object":
            return None
        required = variant.get("required") or []
        props = variant.get("properties") or {}
        if len(required) != 1 or set(props) != set(required):
            return None
        key = required[0]
        if key in seen:
            return None
        seen.add(key)
        arms.append((key, props[key]))
    return arms


def sensitive_map() -> dict[str, set[str]]:
    """Which fields of which schemas carry a secret, per the registry."""
    out: dict[str, set[str]] = {}
    for ns in REGISTRY["namespaces"].values():
        for op in ns["operations"].values():
            if op["request_schema"] and op["sensitive_request_fields"]:
                key = op["request_schema"].lstrip("[]")
                out.setdefault(key, set()).update(op["sensitive_request_fields"])
            if op["response"]["schema"] and op["sensitive_response_fields"]:
                key = op["response"]["schema"].lstrip("[]")
                out.setdefault(key, set()).update(op["sensitive_response_fields"])
    # §5.2 rule 4 (contract 1.77): the registry does not name the two secrets of a factor proof.
    out.setdefault("FactorProof", set()).update({"totp_code", "state_token"})
    return out


def schema_closure() -> list[str]:
    """Every schema reachable from an operation, transitively, sorted."""
    seeds: set[str] = set()
    for ns in REGISTRY["namespaces"].values():
        for op in ns["operations"].values():
            if op["request_schema"]:
                seeds.add(op["request_schema"].lstrip("[]"))
            if op["response"]["schema"]:
                seeds.add(op["response"]["schema"].lstrip("[]"))

    def refs_in(node: Any, found: set[str]) -> None:
        """Collect every ``$ref`` target name appearing anywhere under ``node``."""
        if isinstance(node, list):
            for item in node:
                refs_in(item, found)
        elif isinstance(node, dict):
            if "$ref" in node:
                found.add(node["$ref"].split("/")[-1])
            for value in node.values():
                refs_in(value, found)

    seen: set[str] = set()
    frontier = list(seeds)
    while frontier:
        name = frontier.pop()
        if name in seen or name not in SCHEMAS:
            continue
        seen.add(name)
        found: set[str] = set()
        refs_in(SCHEMAS[name], found)
        frontier.extend(f for f in found if f not in seen)
    return sorted(seen)


def _classify() -> tuple[set[str], set[str]]:
    """Split the spec's schemas into (enums, discriminated unions), by RENDERED name.

    Computed once, up front. A type's NAME never tells you its KIND, and an emitter that
    re-guesses from a name is how a sibling port shipped `Enum::fromArray()` on a backed
    enum.
    """
    enums: set[str] = set()
    unions: set[str] = set()
    for name, schema in SCHEMAS.items():
        if not isinstance(schema, dict):
            continue
        if isinstance(schema.get("enum"), list):
            enums.add(pascal(name))
        elif discriminated(schema):
            unions.add(pascal(name))
    return enums, unions


ENUMS, UNIONS = _classify()

#: Enums modelled as STRINGS with the spec's values as named constants, rather than
#: as an ``enum class``. CONTRACT.md §32.2: "An SDK SHOULD model event types as
#: strings with the six URIs as named constants" -- an enumerator per URI loses the
#: value of a URI this SDK's spec copy does not list (it decodes to ``Unknown``), so a
#: stream carrying a newer event type cannot be read, shown or reasoned about. As a
#: string the value survives decoding AND is sent back as the caller holds it
#: (contract 1.60 §34.2 P12.2 (b), B4): an unseen URI read from the server round-trips
#: through ``update_stream`` unchanged and the server judges it. No client-side list of
#: URIs gates a request, because such a list goes stale; ``is_known_*`` only reports
#: whether a value is one of the constants.
STRING_ENUMS = {"SsfEventType"}


# ---------------------------------------------------------------------------
# C++ naming and types
# ---------------------------------------------------------------------------

MODELS_HPP = "include/axiam/management_models.hpp"
API_HPP = "include/axiam/management.hpp"
MODELS_CPP = "src/management_models.cpp"
OPS_CPP = "src/management_ops.cpp"
TEST_CPP = "tests/test_management_generated.cpp"

BANNER = """// Generated by scripts/gen_management.py from management-registry.json and openapi.json.
// DO NOT EDIT -- your changes will be overwritten. Regenerate with
// `python3 scripts/gen_management.py`; CI verifies the committed output is current.
"""

CPP_KEYWORDS = {
    "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch",
    "char", "class", "compl", "concept", "const", "consteval", "constexpr", "continue",
    "decltype", "default", "delete", "do", "double", "else", "enum", "explicit",
    "export", "extern", "false", "float", "for", "friend", "goto", "if", "inline",
    "int", "long", "mutable", "namespace", "new", "noexcept", "not", "nullptr",
    "operator", "or", "private", "protected", "public", "register", "requires",
    "return", "short", "signed", "sizeof", "static", "struct", "switch", "template",
    "this", "throw", "true", "try", "typedef", "typeid", "typename", "union",
    "unsigned", "using", "virtual", "void", "volatile", "while", "xor",
}


def member(name: str) -> str:
    """A C++ member name: snake_case per §1, keywords suffixed."""
    ident = snake(pascal(name))
    return f"{ident}_" if ident in CPP_KEYWORDS else ident


def method(name: str) -> str:
    """A C++ method name: snake_case per §27.3's C++ row."""
    ident = snake(pascal(name))
    return f"{ident}_" if ident in CPP_KEYWORDS else ident


def handle_type(namespace: str) -> str:
    """The handle class for a namespace (``service_accounts`` -> ``ServiceAccountsApi``)."""
    return f"{pascal(namespace)}Api"


def doc(text: str, indent: str = "", width: int = 96) -> list[str]:
    """A ``///`` Doxygen block -- this repo publishes an API reference from them."""
    paragraphs = [p for p in str(text).split("\n\n") if p.strip()]
    out: list[str] = []
    first = True
    for para in paragraphs or [""]:
        if not first:
            out.append(f"{indent}///")
        rows = [r.strip() for r in para.strip().split("\n")]
        if all(r.startswith("|") for r in rows):
            # A Markdown table (e.g. `KeyAlgorithm`, contract 1.71): reflowing it into prose
            # would run its rows together, so each row is kept on a line of its own.
            out.extend(f"{indent}/// {escape(r)}".rstrip() for r in rows)
            first = False
            continue
        for line in wrap(escape(para), width - len(indent) - 4):
            out.append(f"{indent}/// {line}".rstrip())
        first = False
    return out


def comment(text: str, indent: str = "", width: int = 96) -> list[str]:
    """A ``//`` comment block, for rationale that is not API documentation."""
    return [f"{indent}// {line}".rstrip()
            for line in wrap(escape(text), width - len(indent) - 3)]


# Type names the HAND-WRITTEN core already owns in axiam::management. A model that
# rendered to one of these would silently redefine it -- which is exactly what `Scope`
# did on the first run, since the spec has a schema by that name (a sub-resource
# permission scope) and the per-call override struct had the same one. The generated
# model keeps the spec's name -- renaming it would make C++ the one SDK whose type does
# not match the contract -- and the hand-written type carries a qualifier. This list is
# what makes the NEXT such collision a build failure here rather than a redefinition
# error 3000 lines into a generated header.
RESERVED_TYPES = {"CallScope", "PageRequest", "Page", "Transport", "ManagementApi",
                  "NotFoundError", "ConflictError", "ValidationError", "ManifestApi"}


def model_type(name: str) -> str:
    """The C++ type for a model. Models live in ``axiam::management``."""
    rendered = pascal(name)
    if rendered in RESERVED_TYPES:
        raise SystemExit(
            f"schema {name!r} renders to {rendered!r}, which the hand-written core in "
            "include/axiam/management.hpp already defines. Rename the hand-written type "
            "and add the new name to RESERVED_TYPES -- do NOT rename the model, or C++ "
            "becomes the one SDK whose type does not match the contract."
        )
    return rendered


def enum_value(value: str) -> str:
    """A C++ enum-class enumerator (``pending_review`` -> ``PendingReview``).

    §32's ``SsfEventType`` values are event-type URIs
    (``https://schemas.openid.net/secevent/caep/event-type/session-revoked``). The last
    path segment is what names the event, so that names the enumerator
    (``SessionRevoked``); the URI stays the wire value in ``to_wire``/``*_from_wire``.
    """
    text = str(value)
    if "/" in text:
        text = text.rstrip("/").rsplit("/", 1)[-1]
    rendered = pascal(text)
    if not rendered or not rendered[0].isalpha():
        rendered = f"V{rendered}"
    return f"{rendered}_" if rendered.lower() in CPP_KEYWORDS else rendered


def ref_kind(name: str) -> str:
    """The member kind of a ``$ref`` to the schema rendered ``name``."""
    if name in STRING_ENUMS:
        return "open_string"
    return "enum" if name in ENUMS else "model"


def cpp_field(schema: Any, secret: bool = False) -> dict[str, str]:
    """Map a schema to ``(type, kind)`` for one struct member."""
    if secret:
        return {"decl": "Sensitive<std::string>", "kind": "sensitive", "ref": ""}
    if not isinstance(schema, dict):
        return {"decl": "std::string", "kind": "json_text", "ref": ""}

    if "$ref" in schema:
        name = pascal(schema["$ref"].split("/")[-1])
        return {"decl": name, "kind": ref_kind(name), "ref": name}

    inner = nullable_ref(schema)
    if inner:
        name = pascal(inner)
        return {"decl": name, "kind": ref_kind(name), "ref": name}

    if isinstance(schema.get("allOf"), list) and len(schema["allOf"]) == 1:
        return cpp_field(schema["allOf"][0])

    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)

    if kind == "array":
        item = cpp_field(schema.get("items") or {})
        if item["kind"] in {"string", "model", "enum", "open_string"}:
            return {"decl": f"std::vector<{item['decl']}>", "kind": "vector",
                    "ref": item["ref"] or "std::string"}
        # Anything else keeps its JSON shape rather than getting a bespoke C++ type.
        return {"decl": "std::string", "kind": "json_text", "ref": ""}
    if kind == "integer":
        return {"decl": "std::int64_t", "kind": "int", "ref": ""}
    if kind == "number":
        return {"decl": "double", "kind": "double", "ref": ""}
    if kind == "boolean":
        return {"decl": "bool", "kind": "bool", "ref": ""}
    if kind == "string":
        return {"decl": "std::string", "kind": "string", "ref": ""}

    return {"decl": "std::string", "kind": "json_text", "ref": ""}


PROJECTION_DOC = (
    "Resolved by the list projection only.\n\n"
    "The server resolves this for a whole page in one query, so it is populated by "
    "`list` and is empty on `get` (CONTRACT.md \u00a727.11 rule 4). Empty there means "
    "\"this read does not carry it\", not \"there is nothing bound\" -- this SDK does not "
    "issue a second request to fill it in."
)


def projection_map() -> dict[str, list[dict[str, Any]]]:
    """Members a list projection ADDS to its base schema, keyed by the base's name.

    \u00a727.11 rule 4: the server expresses a projection as an ``allOf`` of the named base
    and an anonymous object, so the added property belongs to no schema in
    ``components``. The registry records it as ``response.projected_fields``; this folds
    it back onto the base struct as an OPTIONAL member, which is what makes it empty on
    the ``get`` that does not project it rather than absent from the type.
    """
    added: dict[str, list[dict[str, Any]]] = {}
    for ns in REGISTRY["namespaces"].values():
        for op in ns["operations"].values():
            response = op.get("response") or {}
            extras = response.get("projected_fields") or []
            base = (response.get("schema") or "").lstrip("[]")
            if not extras or not base:
                continue
            known = {f["name"] for f in added.setdefault(base, [])}
            for extra in extras:
                if extra["name"] not in known:
                    added[base].append(extra)
    return added


PROJECTED: dict[str, list[dict[str, Any]]] = projection_map()

# CONTRACT.md §27.13 S-10 rule 3: `openapi.json` lists `inherit` as REQUIRED on the
# three ROLE-side listings below, because a contract-1.51 server always sends it. A
# server that PREDATES the field -- every server before 1.51 -- sends nothing, exactly
# as it always omitted `inherit` on the subject-side `RoleAssignment` (already optional
# here). Decoding a required field with `j.at(...)` throws on that absence, which fails
# the WHOLE listing (the same failure mode §27.11 rule 1 fixes for an open enum). This
# treats the three as optional for GENERATION purposes only -- the wire `required` list
# in openapi.json is untouched, so a schema-validating client elsewhere is unaffected --
# which gives each struct the SAME `std::optional<bool> inherit` / `inherits()` pair the
# subject-side type already has (the generic rule just below, keyed off the field being
# an optional bool named `inherit`), rather than a second hand-rolled convention for the
# same rule.
LENIENT_OPTIONAL: dict[str, set[str]] = {
    "RoleGroupAssignment": {"inherit"},
    "RoleServiceAccountAssignment": {"inherit"},
    "RoleUserAssignment": {"inherit"},
}


def fields_of(schema_name: str, secrets: set[str]) -> tuple[list[dict[str, Any]], str | None]:
    """Every member of ``schema_name``, in the spec's own order.

    A discriminated union gets two synthetic members: the discriminator, and the whole
    object as raw JSON. C++ could model a sum type with ``std::variant``, but the arms
    here are open-ended server shapes -- a variant would have to be regenerated and would
    break every switch the moment the server grew an arm, where the tag plus payload
    simply carries the new one through.
    """
    schema = SCHEMAS.get(schema_name) or {}
    union = discriminated(schema)
    tagged = None if union else externally_tagged(schema)
    if tagged:
        # Each variant becomes an independently OPTIONAL member, wire-keyed by its own
        # tag. The existing sparse-field serializer already omits a disengaged
        # optional and never emits `null` for one (`emit_to_json_member` /
        # `emit_from_json_member`, unmodified) -- exactly `{"dns": "..."}` XOR
        # `{"ip": "..."}`, never `{}` and never both. No dedicated union machinery is
        # needed; a member per tag IS the externally-tagged shape.
        out: list[dict[str, Any]] = []
        for key, prop_schema in tagged:
            info = cpp_field(prop_schema)
            out.append({
                "wire": key, "name": member(key), "decl": info["decl"], "kind": info["kind"],
                "ref": info["ref"], "required": False, "schema": prop_schema, "secret": False,
                "description": prop_schema.get("description")
                if isinstance(prop_schema, dict) else None,
            })
        return out, schema.get("description")
    if union:
        tag, _arms = union
        return ([
            {"wire": tag, "name": member(tag), "decl": "std::string", "kind": "string",
             "ref": "", "required": True, "schema": {"type": "string"}, "secret": False,
             "description": f"The `{tag}` discriminator naming which variant this is."},
            {"wire": "", "name": "raw", "decl": "std::string", "kind": "union_raw",
             "ref": "", "required": True, "schema": {}, "secret": False,
             "description": "The whole object as the server sent it, to read the "
                            f"variant's own fields from once `{tag}` says which it is."},
        ], schema.get("description"))

    props, required, description = flatten(schema_name)
    required = required - LENIENT_OPTIONAL.get(schema_name, set())
    props = dict(props)
    for extra in PROJECTED.get(schema_name, []):
        if extra["name"] in props:
            continue
        # Never added to `required`: the whole point is that the operation which does NOT
        # project it still decodes, with the member empty (\u00a727.11 rule 4).
        props[extra["name"]] = {
            "type": extra["type"],
            "format": extra.get("format"),
            "description": extra.get("description") or PROJECTION_DOC,
        }
    out: list[dict[str, Any]] = []
    for wire, sub in props.items():
        info = cpp_field(sub, secret=wire in secrets)
        out.append({
            "wire": wire, "name": member(wire), "decl": info["decl"], "kind": info["kind"],
            "ref": info["ref"], "required": wire in required, "schema": sub,
            "secret": wire in secrets,
            "explicit_null": (schema_name, wire) in EXPLICIT_NULL_FIELDS,
            "absent_default": ABSENT_DEFAULTS.get((schema_name, wire)),
            "description": sub.get("description") if isinstance(sub, dict) else None,
        })
    return out, description


def declared(f: dict[str, Any]) -> str:
    """How one member is declared: optional members wear ``std::optional``.

    ``std::optional`` rather than C's ``has_`` flag, and rather than a sentinel: it says
    "absent" in the type, so §27.4 rule 5's "an unset field is OMITTED, not null" is
    something the serializer can act on without a convention to remember.
    """
    if f.get("explicit_null"):
        return f"std::optional<std::optional<{f['decl']}>>"
    return f["decl"] if f["required"] else f"std::optional<{f['decl']}>"


# Field documentation the contract makes an SDK carry ON THE FIELD, appended to the
# spec's own description wherever a model declares a member of that wire name.
# §29.3 rule 2: "an SDK MUST say so where it documents the field" (contract 1.59 R-29).
FIELD_NOTES: dict[str, str] = {
    "restart_required": (
        "It can be `true` beside a `trusted_anchors` number (another listener could not be "
        "reloaded), so do not derive one from the other; `message` explains (§27.13 rule 3)."
    ),
    "external_id": (
        "This attribute binds an account to its directory entry, so it must be one users cannot "
        "write on their own entry (§30.3 rule 11). Keep the default (`entryUUID`, or "
        "`objectGUID` on Active Directory) unless you know that of the other one."
    ),
    "sp_signing_cert_pem": (
        "RSA (2048 bits or more) or ECDSA on P-256, P-384 or P-521; anything else is "
        "refused `400`. An **ECDSA certificate verifies HTTP-POST requests only**: the "
        "HTTP-Redirect binding is RSA-only (CONTRACT.md §29.3 rule 2)."
    ),
}


def field_doc(f: dict[str, Any]) -> str:
    """The one-line description for a member, plus any FIELD_NOTES entry."""
    base = _field_doc(f)
    if f.get("absent_default"):
        base += (f" A response that lacks it (a server older than the field) decodes as "
                 f"`{f['absent_default']}`.")
    note = FIELD_NOTES.get(f["wire"])
    return f"{base} {note}" if note else base


def _field_doc(f: dict[str, Any]) -> str:
    """The spec's description for a member, or a fallback."""
    if f.get("explicit_null"):
        lead = escape(f["description"]) + " " if f["description"] else ""
        return (lead + "Tri-state (§27.4 rule 5, null is not absent): `std::nullopt` "
                "omits the member; an engaged value holding `std::nullopt` is JSON "
                "`null`; a value is a value.")
    if f["description"]:
        return escape(f["description"])
    if f["secret"]:
        return f"The server's `{f['wire']}` field -- a ONE-TIME secret (§27.5)."
    return f"The server's `{f['wire']}` field."


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


def modelled() -> list[tuple[str, str, list[dict[str, Any]]]]:
    """Every schema that becomes a struct, as ``(spec name, C++ name, fields)``."""
    secrets = sensitive_map()
    out = []
    for name in schema_closure():
        rendered = pascal(name)
        if rendered in ENUMS:
            continue
        fields, _ = fields_of(name, secrets.get(name, set()))
        if fields:
            out.append((name, rendered, fields))
    return out



def model_deps(fields: list[dict[str, Any]]) -> set[str]:
    """Model types this struct embeds BY VALUE, and therefore needs complete."""
    out: set[str] = set()
    for f in fields:
        if f["kind"] == "model":
            out.add(f["ref"])
        elif f["kind"] == "vector" and f["ref"] and f["ref"] != "std::string":
            out.add(f["ref"])
    return out


def modelled_ordered() -> list[tuple[str, str, list[dict[str, Any]]]]:
    """Every struct, ordered so a type is defined before anything that embeds it.

    A forward declaration is not enough here: `std::optional<T>` and `std::vector<T>`
    both require a COMPLETE T at the point of instantiation, so a struct holding
    `std::optional<TokenExchangeTrustRequest>` must appear after that struct's
    definition, not merely after its forward declaration.

    Emitted in dependency order rather than solved with indirection, because a
    `unique_ptr` member would change the public API -- every caller would write `*x->y`
    for a field the other ten SDKs expose as a plain value.
    """
    items = modelled()
    by_name = {rendered: (name, rendered, fields) for name, rendered, fields in items}

    out: list[tuple[str, str, list[dict[str, Any]]]] = []
    state: dict[str, str] = {}

    def visit(rendered: str) -> None:
        """Depth-first, deps before dependents."""
        if state.get(rendered) == "done":
            return
        if state.get(rendered) == "open":
            # Two schemas embedding each other by value is not representable in C++ at
            # all -- the struct would have infinite size. The spec has no such pair; if
            # one ever appears, the generator must say so rather than emit code that
            # cannot compile.
            raise SystemExit(
                f"schema cycle through {rendered!r}: two models embed each other by "
                "value, which C++ cannot represent. One side needs indirection."
            )
        entry = by_name.get(rendered)
        if entry is None:
            return
        state[rendered] = "open"
        for dep in sorted(model_deps(entry[2])):
            visit(dep)
        state[rendered] = "done"
        out.append(entry)

    for _name, rendered, _fields in items:
        visit(rendered)
    return out


def enum_values(name: str) -> list[str]:
    """The wire values of an enum schema, in spec order."""
    return [str(v) for v in ((SCHEMAS.get(name) or {}).get("enum") or [])]


def emit_string_enum_header(name: str, rendered: str, values: list[str]) -> list[str]:
    """A STRING_ENUMS member: a string alias, its values as named constants, and a test.

    CONTRACT.md \u00a732.2's SHOULD. The alias keeps the spec's type name on every member
    that carries one, so a field still reads ``std::vector<SsfEventType>``.
    """
    out: list[str] = []
    out.extend(doc(
        ((SCHEMAS.get(name) or {}).get("description") or f"The `{rendered}` values.")
        + "\n\n"
        f"Modelled as a **string**, with the values this SDK's spec copy lists as named "
        f"constants in `{snake(rendered)}` (CONTRACT.md \u00a732.2): a value the server "
        "sends that is not listed decodes as itself, never as a lossy `Unknown`, and is "
        "sent back unchanged -- an unseen value read from the server survives a "
        "read-modify-write, and the server judges it (contract 1.60 \u00a734.2 P12.2 (b)). "
        "This SDK keeps no client-side list that refuses a value the caller typed: such a "
        f"list goes stale. is_known_{snake(rendered)}() only reports whether a value is "
        "one of the constants."))
    out.append(f"using {rendered} = std::string;")
    out.append("")
    out.extend(doc(f"The {len(values)} `{rendered}` values this SDK's spec copy lists."))
    out.append(f"namespace {snake(rendered)} {{")
    for v in values:
        out.append(f'inline constexpr const char k{enum_value(v)}[] = "{v}";')
    out.append(f"}}  // namespace {snake(rendered)}")
    out.append("")
    out.extend(doc(
        f"True when `value` is one of the `{snake(rendered)}` constants. Informational: a "
        "request may carry any value (contract 1.60 B4)."))
    out.append(f"bool is_known_{snake(rendered)}(const std::string& value);")
    out.append("")
    return out


def emit_string_enum_source(name: str, rendered: str, values: list[str]) -> list[str]:
    """``is_known_*`` for a STRING_ENUMS member. Nothing on the request path: see STRING_ENUMS."""
    fn = snake(rendered)
    out = [f"bool is_known_{fn}(const std::string& value) {{"]
    for v in values:
        out.append(f"    if (value == {fn}::k{enum_value(v)}) return true;")
    out.append("    return false;")
    out.append("}")
    out.append("")
    return out


def emit_models_header() -> str:
    """The model structs, enums and page/list aliases."""
    secrets = sensitive_map()
    out = [BANNER, ""]
    out.append("#ifndef AXIAM_MANAGEMENT_MODELS_HPP")
    out.append("#define AXIAM_MANAGEMENT_MODELS_HPP")
    out.append("")
    out.append("#include <cstdint>")
    out.append("#include <optional>")
    out.append("#include <string>")
    out.append("#include <vector>")
    out.append("")
    out.append('#include "axiam/sensitive.hpp"')
    out.append("")
    out.extend(comment(
        "This header deliberately does NOT include <nlohmann/json.hpp>. The vendored "
        "single header is a PRIVATE implementation detail -- CMake adds third_party/ to "
        "the PRIVATE include path and no other public header names it -- so exposing it "
        "here would put a third-party type in the installed API and force nlohmann onto "
        "every consumer's include path.\n\n"
        "A free-form JSON member (`metadata`, `attribute_map`) is therefore raw JSON "
        "TEXT, which the caller hands to whatever parser they already use. The "
        "to_json/from_json hooks live in src/management_json.hpp, which is not "
        "installed."))
    out.append("")
    out.append("namespace axiam::management {")
    out.append("")

    # ---- enums ----
    for name in schema_closure():
        rendered = pascal(name)
        if rendered not in ENUMS:
            continue
        values = enum_values(name)
        if not values:
            continue
        if rendered in STRING_ENUMS:
            out.extend(emit_string_enum_header(name, rendered, values))
            continue
        out.extend(doc((SCHEMAS.get(name) or {}).get("description")
                       or f"The `{rendered}` enumeration from the server's OpenAPI document."))
        if any(enum_value(v) == enum_value("unknown") for v in values):
            raise SystemExit(
                f"enum {rendered}: the spec declares a value whose enumerator collides "
                "with the open-enum carrier this generator appends."
            )
        out.append(f"enum class {rendered} {{")
        for value in values:
            out.append(f"    {enum_value(value)},  ///< Wire value `{value}`.")
        out.append(f"    {enum_value('unknown')},  "
                   "///< A value this SDK's copy of the spec does not list.")
        out.append("};")
        out.append("")
        out.extend(doc(
            f"The wire spelling of a {rendered}, for display and logs; never fails.\n\n"
            f"`{rendered}::{enum_value('unknown')}` spells as the empty string, which no "
            "server value is -- and it is never SENT: a request carrying it is refused "
            "locally with std::invalid_argument (contract 1.60 B5) before any request, never "
            "written as `\"\"` for the "
            "server to refuse (CONTRACT.md \u00a734.2 P12.2, contract 1.59)."))
        out.append(f"std::string to_wire({rendered} value);")
        out.append("")
        out.extend(doc(
            f"Parse a wire value into a {rendered}.\n\n"
            f"An **open** enum: a value this SDK's copy of the spec does not list becomes "
            f"`{rendered}::{enum_value('unknown')}` rather than throwing (CONTRACT.md "
            "\u00a727.11 rule 1). Throwing fails the WHOLE response, so one field of one "
            "record would take down the page it arrived on -- including the records the "
            "caller did ask for.\n\n"
            "It is never mapped to one of the KNOWN enumerators, which is the trap this "
            "used to avoid by throwing: reading a state this SDK does not know as whichever "
            "enumerator happens to be first turns a new server state into a wrong one, and "
            "on this surface these values gate access. A `switch` over this enum needs an "
            f"`{enum_value('unknown')}` arm."))
        out.append(f"{rendered} {snake(rendered)}_from_wire(const std::string& value);")
        out.append("")

    # ---- forward declarations ----
    structs = [rendered for _, rendered, _ in modelled()]
    out.extend(comment(
        "Forward declarations. The spec's types reference each other freely and in both "
        "directions, so every struct is named before any is defined."))
    for rendered in structs:
        out.append(f"struct {rendered};")
    for rendered in HAND_WRITTEN_MODELS:
        out.append(f"struct {rendered};")
    out.append("")

    # ---- structs ----
    for name, rendered, fields in modelled_ordered():
        _, description = fields_of(name, secrets.get(name, set()))
        summary = escape(description) if description else \
            f"The `{rendered}` schema from the server's OpenAPI document."
        tagged = tagged_union_arms(name)
        sparse = tagged is None and all(not f["required"] for f in fields)
        if tagged:
            # CONTRACT 1.52 N3 (C-12): this is NOT a sparse body -- every member being
            # `std::optional` here does not mean each is independently sent or omitted.
            # It is an EXTERNALLY TAGGED union (§27.13): exactly one member is ever
            # engaged, and to_json() refuses (before any request) a value holding
            # neither or both. The generic "sparse body" wording said the opposite --
            # that any subset of members could be engaged at once -- for exactly the
            # struct where that is false.
            tags = ", ".join(f"`{k}`" for k, _ in tagged)
            summary += (
                f"\n\nAn EXTERNALLY TAGGED union (CONTRACT.md §27.13): sent as exactly "
                f"ONE of {tags}, never neither and never both. `to_json()` refuses "
                "(`std::invalid_argument`, before any request) a value that holds neither or "
                "both -- it does not silently drop one, and it does not send `{}` or "
                "both keys.")
        elif sparse:
            summary += (
                "\n\nEvery member is optional, so this is a SPARSE body: an engaged "
                "`std::optional` is sent and a disengaged one is OMITTED from the request "
                "entirely, rather than sent as null (§27.4 rule 5). On a sparse update "
                "those say opposite things, and only omission means \"leave it alone\".")
        out.extend(doc(summary))
        out.append(f"struct {rendered} {{")
        for f in fields:
            optional_note = "" if f["required"] or f.get("explicit_null") else " Optional."
            out.extend(doc(field_doc(f) + optional_note, "    "))
            default = "" if f["required"] else " = std::nullopt"
            if f["required"] and name in REQUIRED_CTOR:
                default = "{}"
            if f.get("absent_default"):
                default = f" = {f['absent_default']}"
            out.append(f"    {declared(f)} {f['name']}{default};")
        for text, decl in MODEL_MEMBERS.get(name, []):
            out.append("")
            out.extend(doc(text, "    "))
            out.append(f"    {decl}")
        # CONTRACT.md §27.13 S-10 rule 3: on a SUBJECT-side role listing, `inherit` is
        # optional and absence means the assignment INHERITS -- true for a server that
        # sends the field and stayed silent, and equally true for one that predates the
        # field entirely. `inherit.value_or(false)` would read every pre-1.51 (and every
        # server-omitted) assignment as non-inheritable, which is backwards; this is the
        # one correct reading, given a name so every caller reaches for it instead of
        # `.value_or(false)`. Emitted for any optional boolean member the spec names
        # `inherit` -- today that is exactly RoleAssignment, generically rather than by
        # a hardcoded struct name, so a future subject-side listing with the same shape
        # gets it automatically.
        if any(f["wire"] == "inherit" and f["kind"] == "bool" and not f["required"]
               for f in fields):
            out.append("")
            out.extend(doc(
                "Whether this assignment inherits (CONTRACT.md §27.13 S-10 rule 3). "
                "`inherit` above is `std::nullopt` both when the server omitted the field "
                "and when it explicitly sent `true`; EITHER WAY that means inherits. Read "
                "this, never `inherit.value_or(false)`.", "    "))
            out.append("    bool inherits() const noexcept { return inherit.value_or(true); }")
        if name in REQUIRED_CTOR:
            req = required_ctor_fields(name)
            names = ", ".join(f"`{f['wire']}`" for f in req)
            out.append("")
            out.extend(doc(
                f"Every required member -- {names} -- in the contract's order. This type "
                "**cannot be built without them** (CONTRACT.md "
                f"{REQUIRED_CTOR[name]}, {ctor_basis(name)}): there is no public default "
                "constructor. Set the optional members afterwards.", "    "))
            out.append(f"    {rendered}(" + ", ".join(ctor_param(f) for f in req) + ");")
            out.append("")
            out.append("private:")
            out.extend(comment(
                "Default construction is for a model that embeds this one by value and "
                "is filled by its decoder; nothing else can reach it.", "    "))
            out.append(f"    {rendered}() = default;")
            for other in required_ctor_embedders(rendered):
                out.append(f"    friend struct {other};")
        out.append("};")
        out.append("")

    out.extend(HAND_WRITTEN_MODELS_TEXT)
    out.append("}  // namespace axiam::management")
    out.append("")
    out.append("#endif  // AXIAM_MANAGEMENT_MODELS_HPP")
    return "\n".join(out) + "\n"


#: The one wire field an EMPTY array must not be sent as.
#:
#: CONTRACT.md 5.2.3 rule 1: `tenant_scope: []` is refused with 400, and an empty
#: vector is exactly what building the field from a filtered collection produces for
#: "no tenants named". The ordinary optional guard is `if (value.field)`, which an
#: ENGAGED optional holding an empty vector passes -- so the empty array reaches the
#: wire and the whole assignment is refused.
#:
#: Deliberately an allowlist of ONE, not a blanket "skip empty arrays". Elsewhere an
#: empty array is meaningful -- a replacement body clearing a list -- and dropping it
#: would make "remove every entry" inexpressible.
#:
#: CONTRACT 1.52 N3 (C-12): `subject_alt_names` joins this set for the same reason --
#: `CreateCertificateRequest{subject_alt_names: std::vector<SubjectAltName>{}}` (an
#: ENGAGED but empty list, built from a filtered collection with nothing left in it, say)
#: is not "no SANs stated"; it is "state a zero-element SAN list", which §27.13 defines
#: no server meaning for. Omitting the key, exactly like an unset optional, is what a
#: caller who built that value actually meant.
OMIT_WHEN_EMPTY = {"tenant_scope", "subject_alt_names"}


def tagged_union_arms(name: str) -> list[tuple[str, Any]] | None:
    """The externally-tagged arms of schema ``name``, if it is that shape.

    Thin wrapper over ``externally_tagged`` keyed by SPEC NAME rather than the schema
    dict, so both emitters below (source generation and the header's struct doc) can
    ask the same question ``fields_of`` already asked once, without threading the
    tagged-ness through every caller of ``modelled_ordered()``.
    """
    return externally_tagged(SCHEMAS.get(name) or {})


def emit_to_json_member(f: dict[str, Any]) -> list[str]:
    """Serialize one member. A disengaged optional is OMITTED, never emitted as null."""
    w, n, kind = f["wire"], f["name"], f["kind"]
    ref = f"value.{n}" if f["required"] else f"*value.{n}"

    if kind == "union_raw":
        return []

    if f.get("explicit_null"):
        # §27.4 rule 5: disengaged omits; engaged-with-nullopt is JSON null.
        engaged = f"**value.{n}"
        return [
            f"    if (value.{n}) {{",
            f'        if (*value.{n}) j["{w}"] = {engaged};',
            f'        else j["{w}"] = nullptr;',
            "    }",
        ]

    if kind == "json_text":
        parse = f"nlohmann::json::parse(value.{n}, nullptr, false)"
        if f["required"]:
            return [f'    {{ auto parsed = {parse}; if (!parsed.is_discarded()) j["{w}"] = parsed; }}']
        return [
            f"    if (value.{n}) {{",
            f"        auto parsed = nlohmann::json::parse(*value.{n}, nullptr, false);",
            f'        if (!parsed.is_discarded()) j["{w}"] = parsed;',
            "    }",
        ]

    if kind == "sensitive":
        # §27.5: this is the one place a secret is revealed, on the way to the wire.
        expr = f"detail::reveal({ref})"
    elif kind == "enum":
        expr = f"send_wire({ref})"
    else:
        expr = ref

    if f["required"]:
        return [f'    j["{w}"] = {expr};']
    # 5.2.3 rule 1 -- see OMIT_WHEN_EMPTY.
    guard = (
        f"if (value.{n} && !value.{n}->empty())"
        if w in OMIT_WHEN_EMPTY
        else f"if (value.{n})"
    )
    return [
        f"    {guard} {{",
        f'        j["{w}"] = {expr};',
        "    }",
    ]


def emit_from_json_member(f: dict[str, Any]) -> list[str]:
    """Deserialize one member, tolerating both an absent key and an explicit null."""
    w, n, kind = f["wire"], f["name"], f["kind"]

    if kind == "union_raw":
        return ["    value.raw = j.dump();"]

    if f.get("explicit_null"):
        # An explicit null is KEPT, distinct from an absent member.
        value = (
            "axiam::detail::require_int(*it)" if f["kind"] == "int" else f"it->get<{f['decl']}>()"
        )
        return [
            f'    if (auto it = j.find("{w}"); it != j.end()) {{',
            f"        if (it->is_null()) value.{n}.emplace(std::nullopt);",
            f"        else value.{n}.emplace({value});",
            "    }",
        ]

    if kind == "json_text":
        if f["required"]:
            return [f'    value.{n} = j.at("{w}").dump();']
        return [
            f'    if (auto it = j.find("{w}"); it != j.end() && !it->is_null()) {{',
            f"        value.{n} = it->dump();",
            "    }",
        ]

    if kind == "sensitive":
        read = f'Sensitive<std::string>(j.at("{w}").get<std::string>())'
        opt_read = f'Sensitive<std::string>(it->get<std::string>())'
    elif kind == "enum":
        read = f'{snake(f["ref"])}_from_wire(j.at("{w}").get<std::string>())'
        opt_read = f'{snake(f["ref"])}_from_wire(it->get<std::string>())'
    elif f["kind"] == "int":
        read = f'axiam::detail::require_int(j.at("{w}"))'
        opt_read = "axiam::detail::require_int(*it)"
    else:
        read = f'j.at("{w}").get<{f["decl"]}>()'
        opt_read = f'it->get<{f["decl"]}>()'

    if f["required"] and f.get("absent_default"):
        # ABSENT_DEFAULTS: absent or null keeps the contract's default, never throws.
        return [
            f"    value.{n} = {f['absent_default']};",
            f'    if (auto it = j.find("{w}"); it != j.end() && !it->is_null()) {{',
            f"        value.{n} = {opt_read};",
            "    }",
        ]
    if f["required"]:
        return [f"    value.{n} = {read};"]
    return [
        f'    if (auto it = j.find("{w}"); it != j.end() && !it->is_null()) {{',
        f"        value.{n} = {opt_read};",
        "    }",
    ]


#: Decoder lines appended after a model's own members (the raw text MODEL_MEMBERS declares).
FROM_JSON_EXTRA: dict[str, list[str]] = {
    "NetworkReplyProfile": [
        '    if (auto it = j.find("termination_action"); it != j.end() && it->is_string()) {',
        "        value.termination_action_wire = it->get<std::string>();",
        "    }",
        '    if (auto it = j.find("service_type"); it != j.end() && it->is_string()) {',
        "        value.service_type_wire = it->get<std::string>();",
        "    }",
    ],
}


def emit_models_source() -> str:
    """to_json / from_json for every model, plus the enum conversions."""
    secrets = sensitive_map()
    out = [BANNER, ""]
    out.append("#include <stdexcept>")
    out.append("#include <utility>")
    out.append("")
    # CONTRACT 1.52 N3 (C-12): an externally-tagged union's to_json() (below) refuses
    # a neither/both value with std::invalid_argument, before any request -- C++'s ValidationError (B5);
    # §27.4 rule 2 uses for a client-side refusal.
    out.append('#include "axiam/errors.hpp"')
    out.append('#include "management_json.hpp"')
    out.append('#include "numeric_date.hpp"')
    out.append("")
    out.append("namespace axiam::management {")
    out.append("")

    for name in schema_closure():
        rendered = pascal(name)
        if rendered not in ENUMS:
            continue
        values = enum_values(name)
        if not values:
            continue
        if rendered in STRING_ENUMS:
            out.extend(emit_string_enum_source(name, rendered, values))
            continue
        out.append(f"std::string to_wire({rendered} value) {{")
        out.append("    switch (value) {")
        for v in values:
            out.append(f'        case {rendered}::{enum_value(v)}: return "{v}";')
        out.extend(comment(
            "The empty string, which no server value is. For display only: send_wire() "
            "below refuses to put it on the wire.", "        "))
        out.append(f'        case {rendered}::{enum_value("unknown")}: return "";')
        out.append("    }")
        out.extend(comment(
            "Unreachable for a value produced by this SDK; present because a switch over "
            "an enum class with an out-of-range value is otherwise undefined.", "    "))
        out.append(f'    return "{values[0]}";')
        out.append("}")
        out.append("")
        out.append(f"{rendered} {snake(rendered)}_from_wire(const std::string& value) {{")
        for v in values:
            out.append(f'    if (value == "{v}") return {rendered}::{enum_value(v)};')
        out.extend(comment(
            "\u00a727.11 rule 1: an unrecognised value decodes, it does not throw. Throwing "
            "here fails the whole response the value arrived in, so one field of one "
            "record takes down the page it was on. It is still never mapped to one of the "
            "KNOWN enumerators -- that would turn a new server state into a wrong one.",
            "    "))
        out.append(f"    return {rendered}::{enum_value('unknown')};")
        out.append("}")
        out.append("")
        out.extend(comment(
            "CONTRACT.md \u00a734.2 P12.2 (contract 1.59): a value this SDK does "
            "not know is refused LOCALLY, before any request -- never sent as \"\", never "
            "left for the server to refuse. Every request-path serialization of this enum "
            "goes through here.", ""))
        out.append(f"static std::string send_wire({rendered} value) {{")
        out.append(f"    if (value == {rendered}::{enum_value('unknown')}) {{")
        out.append(f'        throw std::invalid_argument("{rendered}: a value this SDK does not know is '
                   'never sent (CONTRACT.md \u00a734.2 P12.2)");')
        out.append("    }")
        out.append("    return to_wire(value);")
        out.append("}")
        out.append("")
        out.append(f"void to_json(nlohmann::json& j, const {rendered}& value) {{ j = send_wire(value); }}")
        out.append(f"void from_json(const nlohmann::json& j, {rendered}& value) {{")
        out.append(f"    value = {snake(rendered)}_from_wire(j.get<std::string>());")
        out.append("}")
        out.append("")

    for name in sorted(REQUIRED_CTOR):
        rendered = model_type(name)
        req = required_ctor_fields(name)
        out.append(f"{rendered}::{rendered}(" + ", ".join(ctor_param(f) for f in req) + ")")
        inits = []
        # Member-initializers in DECLARATION order (-Wreorder), not parameter order.
        declared_order = [f["wire"] for f in fields_of(name, secrets.get(name, set()))[0]]
        for f in sorted(req, key=lambda f: declared_order.index(f["wire"])):
            moved = f["kind"] in {"string", "open_string", "vector", "model"}
            inits.append(f"{f['name']}(std::move({f['name']}))" if moved
                         else f"{f['name']}({f['name']})")
        out.append("    : " + ", ".join(inits) + " {}")
        out.append("")

    for name, rendered, fields in modelled_ordered():
        out.append(f"void to_json(nlohmann::json& j, const {rendered}& value) {{")
        tagged = tagged_union_arms(name)
        if tagged:
            # CONTRACT 1.52 N3 (C-12) / §27.13: sent as exactly ONE of the tags below,
            # never neither and never both. Checked BEFORE `j` is built, so a refused
            # value is refused client-side and never partially serialized.
            engaged = " + ".join(f"(value.{member(k)} ? 1 : 0)" for k, _ in tagged)
            tag_list = ", ".join(f"`{k}`" for k, _ in tagged)
            out.append(f"    if (({engaged}) != 1) {{")
            out.append(
                f'        throw std::invalid_argument("{rendered} must set exactly one of '
                f'{tag_list}, never neither and never both '
                f'(CONTRACT.md §27.13 / CONTRACT 1.52 N3 (C-12))");'
            )
            out.append("    }")
        if any(f["kind"] == "union_raw" for f in fields):
            union = discriminated(SCHEMAS.get(name) or {})
            if name in OPEN_UNIONS and union:
                tag, arms = union
                tag_member = member(tag)
                known = " && ".join(f'value.{tag_member} != "{v}"' for v, _ in arms)
                names = ", ".join(f"`{v}`" for v, _ in arms)
                out.extend(comment(
                    f"CONTRACT.md §31.2: an unknown `{tag}` decodes but MUST NOT be sent. "
                    "Refused here, before any request, with no part of the value in the "
                    "message.", "    "))
                out.append(f"    if ({known}) {{")
                out.append(
                    f'        throw std::invalid_argument("{rendered}: `{tag}` must be one of {names}; '
                    'a variant this SDK does not know is never sent (CONTRACT.md §31.2)");')
                out.append("    }")
            out.extend(comment(
                "A union is forwarded EXACTLY as received. Re-encoding from the two "
                "members this SDK models would drop every field belonging to the variant "
                "it does not model -- and the server round-trips those.", "    "))
            out.append("    j = nlohmann::json::parse(value.raw, nullptr, false);")
            if name in OPEN_UNIONS and union:
                out.append("    if (j.is_discarded() || !j.is_object()) j = nlohmann::json::object();")
                out.append(f'    j["{union[0]}"] = value.{member(union[0])};')
            else:
                out.append("    if (j.is_discarded()) j = nlohmann::json::object();")
            out.append("}")
            out.append("")
            out.append(f"void from_json(const nlohmann::json& j, {rendered}& value) {{")
            for f in fields:
                if f["kind"] == "union_raw" and name in OPEN_UNIONS:
                    names = ", ".join(f'"{m}"' for m in RESPONSE_SECRET_MEMBERS)
                    out.extend(comment(
                        "A secret is on no response (§31.2): one a server wrongly sent "
                        "inside the union is dropped rather than kept in `raw`.", "    "))
                    out.append("    nlohmann::json kept = j;")
                    out.append(f"    for (const char* secret : {{{names}}}) kept.erase(secret);")
                    out.append("    value.raw = kept.dump();")
                    continue
                out.extend(emit_from_json_member(f))
            out.append("}")
            out.append("")
            continue

        out.append("    j = nlohmann::json::object();")
        for f in fields:
            out.extend(emit_to_json_member(f))
        out.append("}")
        out.append("")
        out.append(f"void from_json(const nlohmann::json& j, {rendered}& value) {{")
        for f in fields:
            out.extend(emit_from_json_member(f))
        out.extend(FROM_JSON_EXTRA.get(name, []))
        out.append("}")
        out.append("")

    out.append("}  // namespace axiam::management")
    out.append("")
    out.extend(comment(
        "R-27: the REQUIRED_CTOR inputs have no public default constructor, so nlohmann "
        "decodes them through these: built with placeholder required members, then "
        "filled by from_json above, which reads every required member (and throws when "
        "one is absent, as for any other model)."))
    for name in sorted(REQUIRED_CTOR):
        rendered = model_type(name)
        placeholders = ", ".join("{}" for _ in required_ctor_fields(name))
        out.append(f"axiam::management::{rendered} "
                   f"nlohmann::adl_serializer<axiam::management::{rendered}>::from_json(")
        out.append("    const nlohmann::json& j) {")
        out.append(f"    axiam::management::{rendered} value({placeholders});")
        out.append("    axiam::management::from_json(j, value);")
        out.append("    return value;")
        out.append("}")
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


# ---------------------------------------------------------------------------
# Namespace handles (§27.2 / §27.3's C++ row)
# ---------------------------------------------------------------------------


def path_params(op: dict[str, Any]) -> list[str]:
    return re.findall(r"\{([^}]+)\}", op["path"])


def implicit_of(namespace: str, op: dict[str, Any]) -> set[str]:
    """Which path parameters the SDK fills in from the client (§27.4 rule 3)."""
    names = set(path_params(op))
    out = {"org_id"} & names
    if "tenant_id" in names and namespace in IMPLICIT_TENANT_NAMESPACES:
        out.add("tenant_id")
    return out


def paginated_models() -> list[str]:
    out: set[str] = set()
    for ns in REGISTRY["namespaces"].values():
        for op in ns["operations"].values():
            if op["response"]["kind"] == "page" and op["response"]["schema"]:
                out.add(pascal(op["response"]["schema"].lstrip("[]")))
    return sorted(out)


# CONTRACT.md §5.2 rule 4 / §27.16 (d): the registry says `untyped` for these two (the spec's body
# is a nullable StepUpRequest). The surface is three optional arguments (current_password,
# step_up_token, factor_proof); each is sent only when given, and no body (hence no
# Content-Type) when none is. Overridden here, not hand-edited, so --check does not revert it.
STEP_UP_OPS = {("DELETE", "/api/v1/users/{user_id}/mfa-methods/{method_id}"),   # users.delete_mfa_method
               ("POST", "/api/v1/users/{user_id}/reset-mfa")}                   # users.reset_mfa


def op_params(namespace: str, op: dict[str, Any]) -> list[dict[str, str]]:
    """The C++ parameter list for one operation, required before defaulted."""
    implicit = implicit_of(namespace, op)
    params: list[dict[str, str]] = []

    for name in path_params(op):
        if name in implicit:
            continue
        params.append({"name": member(name), "decl": "const std::string&", "kind": "path",
                       "wire": name, "required": "1",
                       "text": f"The `{{{name}}}` path parameter."})

    for q in op["query_params"]:
        if op["paginated"] and q["name"] in {"offset", "limit", "search"}:
            continue
        if q["required"]:
            # An integer the caller read (a `version`, §36.3 rule 2) is an integer in the
            # signature and is sent exactly as given; everything else stays a string.
            is_int = q.get("type") == "integer"
            params.append({"name": member(q["name"]),
                           "decl": "std::int64_t" if is_int else "const std::string&",
                           "kind": "query", "wire": q["name"], "required": "1",
                           "integer": "1" if is_int else "",
                           "text": f"The required `{q['name']}` query parameter."})

    if op["request_body"] != "none" and op["request_schema"]:
        model = model_type(op["request_schema"].lstrip("[]"))
        params.append({"name": "body", "decl": f"const {model}&", "kind": "body",
                       "wire": "", "required": "1", "text": "The request body."})

    if op["request_body"] == "untyped" and (op["method"], op["path"]) in STEP_UP_OPS:
        params.append({"name": "current_password",
                       "decl": "const std::optional<Sensitive<std::string>>&",
                       "kind": "stepup", "wire": "current_password", "required": "",
                       "text": "The caller's current password (§5.2 rule 4): sent as "
                               "`{\"current_password\": ...}` when given, no body otherwise."})
        params.append({"name": "step_up_token",
                       "decl": "const std::optional<Sensitive<std::string>>&",
                       "kind": "stepup", "wire": "step_up_token", "required": "",
                       "text": "The step-up token, instead of the password (contract 1.77)."})
        params.append({"name": "factor_proof",
                       "decl": "const std::optional<SecondFactorProof>&",
                       "kind": "stepup", "wire": "factor_proof", "required": "",
                       "text": "Proof of a second factor, beside the first proof (contract 1.77)."})

    if op["paginated"]:
        params.append({"name": "page", "decl": "const PageRequest&", "kind": "page",
                       "wire": "", "required": "",
                       "text": "Which page to fetch; defaults to the first."})

    for q in op["query_params"]:
        if op["paginated"] and q["name"] in {"offset", "limit", "search"}:
            continue
        if not q["required"]:
            params.append({"name": member(q["name"]),
                           "decl": "const std::optional<std::string>&", "kind": "query",
                           "wire": q["name"], "required": "",
                           "text": f"The optional `{q['name']}` query parameter."})

    return params


def query_expr(p: dict[str, str]) -> str:
    """The `QueryValue` value for one parameter: an integer is spelled in decimal."""
    return f"std::to_string({p['name']})" if p.get("integer") else p["name"]


def query_example(p: dict[str, str]) -> str:
    """A placeholder argument for a required query parameter, in the generated tests."""
    return "1" if p.get("integer") else '"example"'


def response_cpp(op: dict[str, Any]) -> str:
    """The operation's return type."""
    kind = op["response"]["kind"]
    schema = op["response"]["schema"]
    if kind not in ("none", "object", "array", "page", "bytes"):
        raise SystemExit(f"{op['path']}: unknown response kind {kind!r}")
    if kind == "bytes":
        return "std::string"
    if kind == "none" or not schema:
        return "void"
    model = model_type(schema.lstrip("[]"))
    if kind == "page":
        return f"Page<{model}>"
    if kind == "array":
        return f"std::vector<{model}>"
    return model


def op_doc(namespace: str, opname: str, op: dict[str, Any]) -> str:
    """The Doxygen summary for one operation."""
    entry = (SPEC.get("paths") or {}).get(op["path"]) or {}
    node = entry.get(op["method"].lower()) or {}
    described = node.get("summary") or node.get("description")

    lead = f"`{op['method']} {op['path']}`."
    if described:
        lead = f"{escape(described)}\n\n`{op['method']} {op['path']}`."

    kind = op["response"]["kind"]
    if kind == "page":
        lead += ("\n\nReturns ONE page. `Page::total` is the server's count across all "
                 "pages and is not `items.size()` -- see §27.4 rule 4.")
    elif kind == "array":
        lead += ("\n\nReturns the server's complete list. This endpoint is NOT paginated, "
                 "so the result is a plain vector and never a Page (§27.4 rule 4).")
    elif kind == "none":
        lead += "\n\nReturns nothing; the server answers with an empty body."
    elif kind == "bytes":
        lead += ("\n\nReturns the response body byte for byte (§27.8), whatever its media type. It "
                 "holds personal data: keep it out of logs. The request timeout covers the transfer: a "
                 "large export can need a longer one (Client::Builder::request_timeout()).")

    if f"{namespace}.{opname}" == "oauth2_clients.revoke_registration_token":
        lead += ("\n\nRevoking a second time succeeds. An unknown token throws NotFoundError and "
                 "a used one ConflictError.")
    elif op["method"] == "DELETE":
        lead += ("\n\nNOT idempotent (§27.4 rule 6): deleting something already deleted "
                 "throws NotFoundError rather than succeeding quietly.")
    if op["sensitive_response_fields"]:
        fields = ", ".join(f"`{f}`" for f in op["sensitive_response_fields"])
        lead += (f"\n\nThe response carries a ONE-TIME secret ({fields}): the server will "
                 "not return it again, so a caller that does not persist it here cannot "
                 "recover it (§27.5).")
    if not op.get("authenticated", True):
        lead += "\n\nNeeds no session: without one it is sent with no credential."
    note = CALL_SITE_NOTES.get(f"{namespace}.{opname}")
    if note:
        lead += "\n\n" + note
    return lead


def op_decl(namespace: str, opname: str, op: dict[str, Any], defaults: bool) -> str:
    """One operation's declaration; ``defaults`` controls default arguments."""
    params = op_params(namespace, op)
    args = []
    for p in params:
        default = ""
        if defaults and not p["required"]:
            default = " = {}" if p["kind"] == "page" else " = std::nullopt"
        args.append(f"{p['decl']} {p['name']}{default}")
    return f"{response_cpp(op)} {method(opname)}({', '.join(args)})"


def emit_api_header() -> str:
    """Every namespace handle, the Page/PageRequest types, and the §27.4 errors."""
    out = [BANNER, ""]
    out.append("#ifndef AXIAM_MANAGEMENT_HPP")
    out.append("#define AXIAM_MANAGEMENT_HPP")
    out.append("")
    out.append("#include <cstdint>")
    out.append("#include <memory>")
    out.append("#include <optional>")
    out.append("#include <string>")
    out.append("#include <utility>")
    out.append("#include <vector>")
    out.append("")
    out.append('#include "axiam/errors.hpp"')
    out.append('#include "axiam/management_models.hpp"')
    out.append('#include "axiam/second_factor.hpp"')
    out.append("")
    out.append("namespace axiam {")
    out.append("class Client;")
    out.append("}")
    out.append("")
    out.append("namespace axiam::management {")
    out.append("")
    out.extend(doc(
        "One page's worth of `?offset=`/`?limit=`/`?search=` (§27.4 rule 4).\n\n"
        "Default-constructed means the first page at the server's default size, "
        "unfiltered, which is what a caller who does not care about paging gets by "
        "writing nothing."))
    out.append("struct PageRequest {")
    out.append("    std::int64_t offset = 0;   ///< How many items to skip; clamped at 0.")
    out.append("    std::int64_t limit = 50;   ///< How many to ask for; clamped to at least 1.")
    out.append("")
    out.extend(doc(
        "A free-text filter applied by the SERVER, before `offset`/`limit`, or empty for "
        "none.\n\n"
        "Matched case-insensitively against the identifying fields of whatever is being "
        "listed -- a name or username, plus the record id, so a UUID out of a log line "
        "can be pasted in as-is. `Page::total` then counts MATCHES, not rows, which is "
        "what lets a pager built on it show a page count belonging to the result set it "
        "is paging.\n\n"
        "It lives here, beside `offset` and `limit`, rather than as an extra argument on "
        "each of the twenty-six paginated `list` methods. That is what §27.4 rule 4 asks for "
        "and what makes `next()` -- and so `Page::next_request()` -- carry it across a "
        "whole walk: a walk that filtered its first request and dropped the term on the "
        "second would return the matches followed by the unfiltered tail, which reads as "
        "a server bug from the caller's side.\n\n"
        "An empty or all-whitespace term is the SAME request as none: no `search` "
        "parameter is sent at all. A search box that fires on every keystroke sends one "
        "the moment it is cleared, and \"rows containing the empty string\" is a "
        "different question from \"all rows\". The server caps the term's LENGTH and this "
        "SDK deliberately does not re-implement that cap, because a client-side "
        "truncation the server would not have made is a silently different query the "
        "caller has no way to see.", "    "))
    out.append("    std::string search;")
    out.append("")
    out.extend(doc(
        "The `site` filter of `NetworkApi::list_segments`, or unset for none (§36.8 test "
        "4).\n\n"
        "Like `search` it is part of WHICH PAGE this is, so `next()` carries it and a "
        "caller paging `list_segments` does not repeat it by hand. An explicit `site` "
        "argument to `list_segments` wins and is what the returned `Page::request` then "
        "carries. Ignored by every other `list`.", "    "))
    out.append("    std::optional<std::string> site;")
    out.append("")
    out.extend(doc(
        "The page after this one -- same size and same term, advanced by exactly "
        "`limit`.\n\n"
        "This sees only the request, so it is right only for limits up to 200: AXIAM "
        "returns at most 200 rows a page, and a larger limit would skip the rest. Walk "
        "with `Page::next_request()`, which advances by the rows received.", "    "))
    out.append("    PageRequest next() const;")
    out.append("")
    out.extend(doc(
        "A COPY of this request filtered by `term`, leaving this one as it was.", "    "))
    out.append("    PageRequest matching(std::string term) const;")
    out.append("")
    out.extend(doc(
        "The term as it goes on the wire, or empty when there is nothing to send.\n\n"
        "Trims, then treats a blank result as absent -- the same normalisation the server "
        "applies, and the reason absent and blank are the same request. Never truncates; "
        "see the note on `search`.", "    "))
    out.append("    static std::string normalize_search(const std::string& term);")
    out.append("};")
    out.append("")
    out.extend(doc(
        "One page of a paginated response (§27.4 rule 4).\n\n"
        "`total` is the SERVER's count across every page. It is NOT `items.size()`, and "
        "deriving one from the other is how a management tool silently processes the "
        "first fifty of four hundred rows -- so they are separate members and neither is "
        "computed from the other.\n\n"
        "A bare JSON array response is NOT a page and is never modelled as one; those "
        "operations return a plain `std::vector`."))
    out.append("template <typename T>")
    out.append("struct Page {")
    out.append("    std::vector<T> items;     ///< The items on THIS page.")
    out.append("    std::int64_t total = 0;   ///< The server's total across all pages.")
    out.append("    PageRequest request;      ///< The request that produced this page.")
    out.append("")
    out.append("    /// How many items are on THIS page. Deliberately not `total`.")
    out.append("    std::size_t size() const noexcept { return items.size(); }")
    out.append("")
    out.append("    /// True when this page carried nothing -- §27.4 rule 4's stop condition.")
    out.append("    bool empty() const noexcept { return items.empty(); }")
    out.append("")
    out.append("    auto begin() const noexcept { return items.begin(); }")
    out.append("    auto end() const noexcept { return items.end(); }")
    out.append("")
    out.extend(doc(
        "The request that would fetch the page after this one: this page's offset plus "
        "the number of rows received, since the server may return fewer than `limit` "
        "(AXIAM caps a page at 200). Stop walking on an empty page, or once "
        "`request.offset + size()` has reached `total` -- some lists ignore the offset "
        "and never answer an empty page.\n\n"
        "Carries this page's `search` term forward with it (§27.4 rule 4) -- that is "
        "`PageRequest::next()`'s job, so a walk written against `next_request()` filters "
        "every request of the walk rather than only its first.", "    "))
    out.append("    PageRequest next_request() const {")
    out.append("        PageRequest next = request;")
    out.append("        next.offset = request.offset + static_cast<std::int64_t>(items.size());")
    out.append("        return next;")
    out.append("    }")
    out.append("};")
    out.append("")

    out.extend(doc(
        "`404 Not Found` on the management surface -- §27.4 rule 7.\n\n"
        "Derives from AuthzError, which is not the obvious parent and is the point. AXIAM "
        "is multi-tenant, and the server answers `404` for an object belonging to another "
        "tenant PRECISELY SO a probing caller cannot tell \"does not exist\" from "
        "\"exists, not yours\". Classifying it as an authorization outcome keeps the SDK "
        "from re-drawing a line the server deliberately refused to draw.\n\n"
        "A `catch (const AuthzError&)` written before §27 existed still catches it, which "
        "is exactly the property the rule asks for -- and AuthzChallengeError already set "
        "that precedent here."))
    out.append("class NotFoundError : public AuthzError {")
    out.append("public:")
    out.append("    explicit NotFoundError(const std::string& message) : AuthzError(message) {}")
    out.append("};")
    out.append("")
    out.extend(doc(
        "`409 Conflict` on the management surface -- §27.4 rule 7.\n\n"
        "Derives from AuthzError because §2 already maps `409` there as a resource-level "
        "refusal; rule 7 KEEPS that mapping rather than moving it."))
    out.append("class ConflictError : public AuthzError {")
    out.append("public:")
    out.append("    explicit ConflictError(const std::string& message) : AuthzError(message) {}")
    out.append("")
    out.append("    ConflictError(const std::string& message, std::optional<std::string> reason_code)")
    out.append("        : AuthzError(message), reason_code_(std::move(reason_code)) {}")
    out.append("")
    out.extend(doc(
        "The `409` body's `reason_code` (§36.4, contract 1.62): which of the server's "
        "conflicts this is -- `stale_version`, `strands_profile`, `has_children`, "
        "`site_gone`, `duplicate_name`, `duplicate_vlan`, `duplicate_rank`, "
        "`profile_exists`, `other` on the `network` operations. **Branch on this, never "
        "on `what()`**, which carries text for a human. The vocabulary is open: a value "
        "this SDK does not know is returned verbatim. `std::nullopt` when the body had "
        "none (a server before 1.1.0, or an operation that does not name one).", "    "))
    out.append("    const std::optional<std::string>& reason_code() const noexcept { return reason_code_; }")
    out.append("")
    out.append("private:")
    out.append("    std::optional<std::string> reason_code_;")
    out.append("};")
    out.append("")
    out.extend(doc(
        "`400`/`422` on the management surface -- §27.4 rule 7.\n\n"
        "Derives from NetworkError, inherited from §2's own `400` row. That placement has "
        "one consequence worth naming: §16 retries NetworkError, so without care a body "
        "the server has already rejected would be sent three times. §27.4 rule 8 (only "
        "GET is retried) and an explicit exclusion for this type are what stop it."))
    out.append("class ValidationError : public NetworkError {")
    out.append("public:")
    out.append("    explicit ValidationError(const std::string& message) : NetworkError(message) {}")
    out.append("};")
    out.append("")

    out.extend(doc(
        "Per-call override of the `{org_id}`/`{tenant_id}` a route substitutes (§27.4 "
        "rule 3).\n\n"
        "Applied with a handle's `in_org()` / `for_tenant()`, which return a NEW handle "
        "rather than mutating the one you called them on. An administrator holding a "
        "handle to their own tenant should not find it repointed at someone else's "
        "because an unrelated code path re-scoped a shared object -- and on a management "
        "surface that failure mode WRITES to the wrong tenant."))
    out.append("struct CallScope {")
    out.append("    std::optional<std::string> org_id;     ///< Overrides `{org_id}`.")
    out.append("    std::optional<std::string> tenant_id;  ///< Overrides `{tenant_id}`.")
    out.append("};")
    out.append("")
    out.append("class Transport;    // defined in src/management_transport.hpp")
    out.append("class ManifestApi;  // defined in axiam/management_manifest.hpp")
    out.append("")

    # ---- handles ----
    for namespace, nsdef in REGISTRY["namespaces"].items():
        cls = handle_type(namespace)
        out.extend(doc(
            escape(nsdef["doc"]) +
            f"\n\nThe `{namespace}` namespace handle (§27.2), reached as "
            f"`client.management().{method(namespace)}()`. §27.3's C++ row is "
            "`client.service_accounts().rotate_secret(id)` -- a method returning a handle, "
            "snake_case -- and that is what this is.\n\n"
            "Every method goes through the one shared transport, so §3 CSRF, the §4 cookie "
            "jar, the §5 tenant header, §6 TLS, §16 retry and §19 telemetry apply without "
            "this class doing anything to opt in (§27.8)."))
        out.append(f"class {cls} {{")
        out.append("public:")
        out.append(f"    {cls}(std::shared_ptr<Transport> transport, CallScope scope);")
        out.append("")
        out.extend(doc(
            "A COPY of this handle scoped to `org_id` (§27.4 rule 3). Returns a new handle; "
            "the one you called it on is untouched.", "    "))
        out.append(f"    {cls} in_org(std::string org_id) const;")
        out.append("")
        out.extend(doc(
            "A COPY of this handle scoped to `tenant_id` (§27.4 rule 3). See in_org().",
            "    "))
        out.append(f"    {cls} for_tenant(std::string tenant_id) const;")
        out.append("")
        for opname, op in nsdef["operations"].items():
            tags = [f"@param {p['name']} {p['text']}" for p in op_params(namespace, op)]
            block = doc(op_doc(namespace, opname, op), "    ")
            if tags:
                block.append("    ///")
                block.extend(f"    /// {t}" for t in tags)
            out.extend(block)
            out.append(f"    {op_decl(namespace, opname, op, defaults=True)};")
            out.append("")
        out.append("private:")
        out.append("    std::shared_ptr<Transport> transport_;")
        out.append("    CallScope scope_;")
        out.append("};")
        out.append("")

    # ---- root ----
    out.extend(doc(
        f"The CONTRACT.md §27 management surface: {OP_COUNT} operations across "
        f"{NS_COUNT} namespaces.\n\n"
        "Reached as `client.management()`. Each accessor hands back a namespace handle "
        "(§27.2) that can be re-scoped per call with `in_org()` / `for_tenant()`.\n\n"
        "Handles are constructed on demand rather than cached. §27.4 rule 10 forbids "
        "caching RESPONSES, not handles -- but a handle is a shared pointer and a scope, "
        "and building one per call keeps `in_org()` from having anything shared to mutate."))
    out.append("class ManagementApi {")
    out.append("public:")
    out.append("    explicit ManagementApi(std::shared_ptr<Transport> transport, CallScope scope);")
    out.append("")
    for namespace, nsdef in REGISTRY["namespaces"].items():
        out.extend(doc(escape(nsdef["doc"]), "    "))
        out.append(f"    {handle_type(namespace)} {method(namespace)}() const;")
        out.append("")
    out.extend(doc(
        "The §27.6 declarative layer: plan and apply a manifest.\n\n"
        "`plan()` writes nothing; `apply()` performs the plan, stops at the first failure "
        "and does not roll back (§27.7).", "    "))
    out.append("    ManifestApi manifest() const;")
    out.append("")
    out.append("private:")
    out.append("    std::shared_ptr<Transport> transport_;")
    out.append("    CallScope scope_;")
    out.append("};")
    out.append("")
    out.append("}  // namespace axiam::management")
    out.append("")
    out.append("#endif  // AXIAM_MANAGEMENT_HPP")
    return "\n".join(out) + "\n"


JSON_HPP = "src/management_json.hpp"


def emit_json_header() -> str:
    """The nlohmann ADL hooks, in an INTERNAL header.

    Separate from the public models header because the vendored nlohmann single header is
    a private implementation detail of this library -- putting `nlohmann::json` in an
    installed header would make every consumer of the SDK a consumer of our JSON library
    too, pinned to our version of it.
    """
    out = [BANNER, ""]
    out.append("#ifndef AXIAM_MANAGEMENT_JSON_HPP")
    out.append("#define AXIAM_MANAGEMENT_JSON_HPP")
    out.append("")
    out.append("#include <nlohmann/json.hpp>")
    out.append("")
    out.append('#include "axiam/management_models.hpp"')
    out.append("")
    out.append("namespace axiam::management {")
    out.append("")
    for name in schema_closure():
        rendered = pascal(name)
        if rendered not in ENUMS or rendered in STRING_ENUMS or not enum_values(name):
            continue
        out.append(f"void to_json(nlohmann::json& j, const {rendered}& value);")
        out.append(f"void from_json(const nlohmann::json& j, {rendered}& value);")
    out.append("")
    out.extend(comment(
        "to_json OMITS a disengaged optional rather than emitting null (§27.4 rule 5). On "
        "a sparse update those say opposite things -- \"erase this\" versus \"leave it "
        "alone\" -- and only omission means the second."))
    for _name, rendered, _fields in modelled_ordered():
        out.append(f"void to_json(nlohmann::json& j, const {rendered}& value);")
        out.append(f"void from_json(const nlohmann::json& j, {rendered}& value);")
    out.append("")
    out.append("}  // namespace axiam::management")
    out.append("")
    out.extend(comment(
        "R-27 (CONTRACT.md \u00a729.8 t1, \u00a730.8 t4, \u00a731.8 t3, \u00a732.8 t1): "
        "these inputs cannot be default-constructed, so nlohmann's default serializer, "
        "which default-constructs, cannot decode them. Each specialization decodes "
        "through the constructor and encodes through the to_json above."))
    out.append("namespace nlohmann {")
    for name in sorted(REQUIRED_CTOR):
        rendered = model_type(name)
        out.append("template <>")
        out.append(f"struct adl_serializer<axiam::management::{rendered}> {{")
        out.append(f"    static axiam::management::{rendered} from_json(const json& j);")
        out.append(f"    static void to_json(json& j, const axiam::management::{rendered}& value) {{")
        out.append("        axiam::management::to_json(j, value);")
        out.append("    }")
        out.append("};")
    out.append("}  // namespace nlohmann")
    out.append("")
    out.append("#endif  // AXIAM_MANAGEMENT_JSON_HPP")
    return "\n".join(out) + "\n"



# ---------------------------------------------------------------------------
# Operation implementations
# ---------------------------------------------------------------------------


def emit_op_body(namespace: str, opname: str, op: dict[str, Any]) -> list[str]:
    """One operation implementation on its handle."""
    params = op_params(namespace, op)
    implicit = implicit_of(namespace, op)
    canonical = f"{namespace}.{opname}"
    kind = op["response"]["kind"]
    schema = op["response"]["schema"]
    cls = handle_type(namespace)

    out = [f"{response_cpp(op)} {cls}::{op_decl(namespace, opname, op, defaults=False).split(' ', 1)[1]} {{"]

    # path values
    entries = []
    for name in path_params(op):
        if name == "org_id" and name in implicit:
            entries.append('{"org_id", transport_->org_id(scope_)}')
        elif name == "tenant_id" and name in implicit:
            entries.append('{"tenant_id", transport_->tenant_id(scope_)}')
        else:
            entries.append(f'{{"{name}", {member(name)}}}')
    out.append("    const std::vector<PathValue> values{" + ", ".join(entries) + "};")

    # query values
    queries = [p for p in params if p["kind"] == "query"]
    if op["paginated"]:
        # A `site` query parameter is part of WHICH PAGE this is (contract 1.62 §36.8 test 4):
        # an explicit argument wins, otherwise the page request's own `site` is used, and the
        # request the Page records carries it so `next_request()` keeps it.
        has_site = any(p["wire"] == "site" for p in queries)
        if has_site:
            out.append("    PageRequest effective = page;")
            out.append("    if (site) effective.site = site;")
        out.append(f"    auto query = Transport::paging({'effective' if has_site else 'page'});")
        for p in queries:
            if p["wire"] == "site":
                out.append('    query.push_back({"site", effective.site});')
            else:
                out.append(f'    query.push_back({{"{p["wire"]}", {query_expr(p)}}});')
    elif queries:
        out.append("    const std::vector<QueryValue> query{"
                   + ", ".join(f'{{"{p["wire"]}", {query_expr(p)}}}' for p in queries) + "};")
    else:
        out.append("    const std::vector<QueryValue> query{};")

    body_param = next((p for p in params if p["kind"] == "body"), None)
    if canonical in PRECHECKS:
        # A local refusal, before the request is built (see management_checks.hpp).
        out.append(f"    checks::{PRECHECKS[canonical]}(body);")
    step_up = next((p for p in params if p["kind"] == "stepup"), None)
    if step_up:
        # §5.2 rule 4: the body exists only when the password was given.
        out.append("    const std::optional<nlohmann::json> payload =")
        out.append("        checks::step_up_body(current_password, step_up_token, factor_proof);")
    elif body_param:
        out.append("    const std::optional<nlohmann::json> payload = nlohmann::json(body);")
    else:
        out.append("    const std::optional<nlohmann::json> payload = std::nullopt;")

    public = "" if op.get("authenticated", True) else ", /*needs_session=*/false"
    if public and kind == "bytes":
        raise SystemExit(f"{canonical}: a raw answer without a session is not supported")
    call = (f'    const auto response = transport_->send("{canonical}", "{op["method"]}", '
            f'"{op["path"]}",\n                                            values, query, payload{public});')
    if kind == "bytes":
        if body_param or step_up:
            raise SystemExit(f"{canonical}: a raw answer to a request body is not supported")
        out.pop()  # the unused payload
        out.append(f'    return transport_->send_bytes("{canonical}", "{op["method"]}", '
                   f'"{op["path"]}",\n                                  values, query);')
        out.append("}")
        return out
    if kind == "none" or not schema:
        out.append(call.replace("const auto response = ", "", 1))
        out.append("}")
        return out

    out.append(call)
    if canonical == "service_accounts.rotate_secret":
        out.append("    // §12.1: the rotation ends this account's device token. Dropped before the answer")
        out.append("    // is parsed: the server has rotated whatever it says.")
        out.append("    transport_->drop_account_token(sa_id);")
    out.append("")
    model = model_type(schema.lstrip("[]"))
    if kind == "page":
        page_ref = "effective" if any(p["wire"] == "site" for p in queries) and op["paginated"] else "page"
        out.append(f"    return Transport::to_page<{model}>(response, {page_ref}, \"{canonical}\");")
    elif kind == "array":
        out.append(f"    return Transport::decode<std::vector<{model}>>(response, \"{canonical}\");")
    else:
        out.append(f"    return Transport::decode<{model}>(response, \"{canonical}\");")
    out.append("}")
    return out


def emit_ops_source() -> str:
    """Every handle class's implementation, plus Client::management()."""
    out = [BANNER, ""]
    out.append('#include "axiam/management.hpp"')
    out.append("")
    out.append('#include "management_checks.hpp"')
    out.append('#include "management_json.hpp"')
    out.append('#include "management_transport.hpp"')
    out.append("")
    out.extend(comment(
        "management_json.hpp before management_transport.hpp on purpose: nlohmann finds "
        "from_json/to_json by ADL at the point a template is INSTANTIATED, and "
        "Transport::to_page<T> instantiates get<T>() -- so the hooks must already be "
        "declared when that header is parsed."))
    out.append("")
    out.append("namespace axiam::management {")
    out.append("")

    for namespace, nsdef in REGISTRY["namespaces"].items():
        cls = handle_type(namespace)
        out.append(f"{cls}::{cls}(std::shared_ptr<Transport> transport, CallScope scope)")
        out.append("    : transport_(std::move(transport)), scope_(std::move(scope)) {}")
        out.append("")
        out.extend(comment(
            "A COPY, not a mutation. §27.4 rule 3: an administrator holding a handle to "
            "their own tenant should not find it repointed at someone else's because an "
            "unrelated code path re-scoped a shared object -- and on a management surface "
            "that failure mode writes to the wrong tenant rather than merely reading."))
        out.append(f"{cls} {cls}::in_org(std::string org) const {{")
        out.append("    CallScope next = scope_;")
        out.append("    next.org_id = std::move(org);")
        out.append(f"    return {cls}(transport_, std::move(next));")
        out.append("}")
        out.append("")
        out.append(f"{cls} {cls}::for_tenant(std::string tenant) const {{")
        out.append("    CallScope next = scope_;")
        out.append("    next.tenant_id = std::move(tenant);")
        out.append(f"    return {cls}(transport_, std::move(next));")
        out.append("}")
        out.append("")
        for opname, op in nsdef["operations"].items():
            out.extend(emit_op_body(namespace, opname, op))
            out.append("")

    out.append("ManagementApi::ManagementApi(std::shared_ptr<Transport> transport, CallScope scope)")
    out.append("    : transport_(std::move(transport)), scope_(std::move(scope)) {}")
    out.append("")
    for namespace in REGISTRY["namespaces"]:
        cls = handle_type(namespace)
        out.append(f"{cls} ManagementApi::{method(namespace)}() const {{")
        out.append(f"    return {cls}(transport_, scope_);")
        out.append("}")
        out.append("")

    out.append("}  // namespace axiam::management")
    out.append("")
    out.append("namespace axiam {")
    out.append("")
    out.extend(comment(
        "The one place the §27 surface is attached to a Client. Defined here rather than "
        f"in client.cpp so that translation unit keeps knowing nothing about the "
        f"{OP_COUNT} generated operations."))
    out.append("management::ManagementApi Client::management() {")
    out.append("    p_->ensure_open();")
    out.append("    management::CallScope scope;")
    out.append("    return management::ManagementApi("
               "std::make_shared<management::Transport>(p_), std::move(scope));")
    out.append("}")
    out.append("")

    out.extend(comment(
        "§27.2/§27.3: the namespace handles also sit DIRECTLY on the client, which is "
        "the form §27.3's C++ row shows -- `client.service_accounts().rotate_secret(id)`. "
        "§27.2 rule 4 makes the single `management()` accessor above the ADDITIONAL one, "
        "and requires that where an SDK offers both they return equivalent handles; "
        "these forward to it, so equivalence is structural rather than a promise two "
        "code paths have to keep."))
    for namespace in REGISTRY["namespaces"]:
        cls = f"management::{handle_type(namespace)}"
        out.append(f"{cls} Client::{method(namespace)}() {{")
        out.append(f"    return management().{method(namespace)}();")
        out.append("}")
        out.append("")

    out.append("}  // namespace axiam")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Generated conformance test
# ---------------------------------------------------------------------------


MAX_EXAMPLE_DEPTH = 10


def example_json(schema: Any, depth: int = 0) -> Any:
    """A plausible wire value for ``schema`` -- what the fake transport returns.

    ``depth`` only guards against a self-referencing schema; it counts two steps per
    ``$ref`` hop (one here, one in ``example_for``). Contract 1.58's
    ``SamlSpMetadataDraft -> SamlServiceProviderInput -> AcsEndpoint -> SamlBinding`` is
    the first legitimate chain deeper than the old bound of 6, which cut it off with a
    ``null`` the decoder then refused.
    """
    if depth > MAX_EXAMPLE_DEPTH or not isinstance(schema, dict):
        return None
    if "$ref" in schema:
        return example_for(schema["$ref"].split("/")[-1], depth + 1)
    inner = nullable_ref(schema)
    if inner:
        return example_for(inner, depth + 1)
    if isinstance(schema.get("allOf"), list) and len(schema["allOf"]) == 1:
        return example_json(schema["allOf"][0], depth)
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind == "array":
        return [example_json(schema.get("items") or {}, depth + 1)]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.5
    if kind == "boolean":
        return True
    if kind == "string":
        fmt = schema.get("format")
        if fmt == "uuid":
            return EXAMPLE_UUID
        if fmt == "date-time":
            return EXAMPLE_TIME
        return "example"
    if kind == "object" or "properties" in schema or "additionalProperties" in schema:
        return {k: example_json(v, depth + 1) for k, v in (schema.get("properties") or {}).items()}
    return {}


def example_for(name: str, depth: int = 0) -> Any:
    """A plausible wire object for the named schema."""
    if depth > MAX_EXAMPLE_DEPTH:
        return None
    schema = SCHEMAS.get(name) or {}
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    union = discriminated(schema)
    if union:
        tag, arms = union
        value, payload = arms[0]
        resolved = resolve_ref(payload) if "$ref" in payload else payload
        out = {tag: value}
        for k, sub in (resolved.get("properties") or {}).items():
            out[k] = example_json(sub, depth + 1)
        return out
    tagged = externally_tagged(schema)
    if tagged:
        # CONTRACT 1.52 N3 (C-12): an externally-tagged example MUST engage exactly
        # ONE arm -- `flatten()` sees no top-level `properties` on a bare `oneOf` and
        # reports zero fields, so falling through to the generic path below produced
        # `{}` (neither tag engaged), which the round-trip test then decoded into a
        # value `to_json()`'s N3 refusal correctly rejects on re-encode. The FIRST
        # arm, same convention `discriminated()` uses just above.
        key, prop_schema = tagged[0]
        return {key: example_json(prop_schema, depth + 1)}
    props, _, _ = flatten(name)
    return {k: example_json(v, depth + 1) for k, v in props.items()}


def example_response(op: dict[str, Any]) -> Any:
    """The body the fake transport returns, honouring ``response.kind``.

    Reads ``response.kind`` and never infers plurality from the schema NAME -- the
    registry's ``response.schema`` carries no ``[]`` prefix, so a generator guessing from
    the name types all 13 bare-array reads as single objects.
    """
    kind = op["response"]["kind"]
    schema = op["response"]["schema"]
    if kind == "none" or not schema:
        return None
    body = example_for(schema.lstrip("[]"))
    if kind == "page":
        return {"items": [body], "total": 1, "offset": 0, "limit": 50}
    if kind == "array":
        return [body]
    return body


def cpp_raw_string(text: str) -> str:
    """A raw string literal, so a JSON fixture needs no escaping."""
    return 'R"json(' + text + ')json"'


def expected_path(op: dict[str, Any]) -> str:
    return re.sub(r"\{[^}]+\}", EXAMPLE_UUID, op["path"])


def test_body_setup(schema_name: str, var: str = "body") -> list[str]:
    """Statements that make a default-constructed request body SENDABLE.

    A default-constructed ``OPEN_UNIONS`` member carries an empty tag, which its
    ``to_json()`` refuses (§31.2) -- correctly, and before any request, so a generated
    case sending ``Model body{}`` would test the refusal rather than the route. Engage the
    first arm of each such member instead.
    """
    out: list[str] = []
    fields, _ = fields_of(schema_name, sensitive_map().get(schema_name, set()))
    for f in fields:
        if f["kind"] != "model" or f["ref"] not in OPEN_UNIONS:
            continue
        union = discriminated(SCHEMAS.get(f["ref"]) or {})
        if not union:
            continue
        tag, arms = union
        target = f"{var}.{f['name']}" if f["required"] else f"{var}.{f['name']}.emplace()"
        out.append(f'    {target}.{member(tag)} = "{arms[0][0]}";')
    return out


def emit_test() -> str:
    """One conformance case per operation: right method, right path, decodes."""
    out = [BANNER, ""]
    out.append("#include <string>")
    out.append("")
    out.append('#include "assert.hpp"')
    out.append('#include "axiam/axiam.hpp"')
    out.append('#include "axiam/management.hpp"')
    out.append('#include "management_test_util.hpp"')
    out.append("")
    out.extend(comment(
        f"One case per CONTRACT.md §27 operation -- all {OP_COUNT} of them.\n\n"
        "Each asserts the operation issues the METHOD the registry names against the PATH "
        "the registry names, and that the response decodes into the model without "
        "throwing. The fake transport sits at the BOTTOM of the real client, so a §27.8 "
        "violation (an operation opening its own request path) fails these rather than "
        "passing them.\n\n"
        "Generated by scripts/gen_management.py; CI re-runs it with --check."))
    out.append("")
    out.append("namespace {")
    out.append("")
    out.append("using namespace axiam;")
    out.append("using namespace axiam::management;")
    out.append("")

    count = 0
    for namespace, nsdef in REGISTRY["namespaces"].items():
        for opname, op in nsdef["operations"].items():
            count += 1
            params = op_params(namespace, op)
            body = example_response(op)
            name = f"management {namespace}.{opname} reaches its route"

            out.append(f'AXIAM_TEST("{name}") {{')
            raw = op["response"]["kind"] == "bytes"
            if raw:
                out.append('    auto fixture = axtest::mgmt::signed_in(200, "line\\n");')
            elif body is None:
                out.append("    auto fixture = axtest::mgmt::signed_in(204, \"\");")
            else:
                out.append("    auto fixture = axtest::mgmt::signed_in(200,")
                out.append("        " + cpp_raw_string(json.dumps(body)) + ");")

            args = []
            for p in params:
                if p["kind"] == "path":
                    args.append(f'"{EXAMPLE_UUID}"')
                elif p["kind"] == "query" and p["required"]:
                    args.append(query_example(p))
                elif p["kind"] == "body":
                    bschema = op["request_schema"].lstrip("[]")
                    bmodel = model_type(bschema)
                    if bschema in REQUIRED_CTOR:
                        # R-27: no default constructor; every required member given.
                        placeholders = ", ".join(
                            "{}" for _ in required_ctor_fields(bschema))
                        out.append(f"    {bmodel} body({placeholders});")
                    else:
                        out.append(f"    {bmodel} body{{}};")
                    out.extend(test_body_setup(op["request_schema"].lstrip("[]")))
                    out.extend(f"    {line}" for line in
                               PRECHECK_TEST_SETUP.get(f"{namespace}.{opname}", []))
                    args.append("body")
            call = (f"fixture.client.management().{method(namespace)}()."
                    f"{method(opname)}(" + ", ".join(args) + ")")
            if raw:
                out.append(f'    AXIAM_CHECK({call} == "line\\n");')
            elif op["response"]["kind"] == "none" or not op["response"]["schema"]:
                out.append(f"    {call};")
            else:
                out.append(f"    const auto result = {call};")
                out.append("    (void) result;")
            out.append("")
            out.append(f'    AXIAM_CHECK(fixture.state->last().method == "{op["method"]}");')
            out.append("    AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) == "
                       f'"{expected_path(op)}");')
            out.append("}")
            out.append("")

    out.extend(comment(
        f"§27.9: all {count} registry operations are covered by a case above.\n\n"
        "Counted from the test registry rather than written as a literal on both sides. "
        f"`AXIAM_CHECK({count} == {count})` is a tautology, and a case removed by a bad "
        "regeneration would still pass it -- this fails instead."))
    out.append(f'AXIAM_TEST("management surface covers all {count} registry operations") {{')
    out.append("    int reached = 0;")
    out.append("    for (const auto& test : axtest::registry()) {")
    out.append('        if (test.name.rfind("management ", 0) == 0 &&')
    out.append('            test.name.find("reaches its route") != std::string::npos) {')
    out.append("            ++reached;")
    out.append("        }")
    out.append("    }")
    out.append(f"    AXIAM_CHECK(reached == {count});")
    out.append("}")
    out.append("")
    out.append("}  // namespace")
    return "\n".join(out) + "\n"



MODELS_TEST_CPP = "tests/test_management_models_generated.cpp"


def emit_models_test() -> str:
    """Round-trip every model and every enum, and scope every namespace handle.

    The operation suite in ``test_management_generated.cpp`` proves each route is
    reached and that its response DECODES. That leaves three things it cannot see, all
    of which fail silently:

    * a model whose ``to_json`` drops a field ``from_json`` reads -- the operation suite
      only ever decodes, so a write-side omission never surfaces;
    * an enumerator no fixture happens to carry, whose wire spelling is therefore
      whatever the generator wrote and nothing has ever compared against the spec;
    * ``in_org()`` / ``for_tenant()``, which are 48 functions the operation suite never
      calls because it always uses the client's own scope.

    So the assertions here are: encode-after-decode equals the wire object exactly
    (nothing dropped, nothing invented), every enumerator survives both directions and
    an unknown value is REPORTED rather than mapped to the first enumerator, and a
    re-scoped handle is a NEW handle that leaves the original pointing where it was.

    Reaches ``management_json.hpp``, which is internal rather than installed: the ADL
    hooks are an implementation detail of the request path, and a test is the one place
    that detail is worth addressing directly. ``tests/test_refresh_guard.cpp`` does the
    same for the §9 guard, which is why ``src/`` is on the test target's include path.

    Generated by scripts/gen_management.py; CI re-runs it with --check.
    """
    out = [BANNER, ""]
    out.append("#include <stdexcept>")
    out.append("#include <string>")
    out.append("")
    out.append('#include "assert.hpp"')
    out.append('#include "axiam/axiam.hpp"')
    out.append('#include "axiam/management.hpp"')
    out.append("")
    out.extend(comment(
        "Internal, not installed -- see the generator's emit_models_test() docstring."))
    out.append('#include "management_json.hpp"')
    out.append("")
    out.append('#include "management_test_util.hpp"')
    out.append("")
    out.append("namespace {")
    out.append("")
    out.extend(comment(
        "Only the management namespace is opened. `using namespace axiam;` alongside it "
        "makes names the two share -- OpaqueEnrollment is one -- ambiguous, and the "
        "resulting diagnostic (\"parse error in template argument list\") points at the "
        "use site rather than the directive.", "", ))
    out.append("using namespace axiam::management;")
    out.append("")

    # ---- Pass A: every model round-trips ---------------------------------
    models = 0
    for name, rendered, _fields in modelled_ordered():
        example = example_for(name)
        if not isinstance(example, dict) or not example:
            # A model with no properties has nothing to lose in a round trip, and an
            # equality assertion over two empty objects asserts nothing. Skipped rather
            # than emitted as a passing tautology.
            continue
        models += 1
        out.append(f'AXIAM_TEST("management model {rendered} round-trips without losing a field") {{')
        out.append("    const auto wire = nlohmann::json::parse(")
        out.append("        " + cpp_raw_string(json.dumps(example, sort_keys=True)) + ");")
        out.append("")
        out.append(f"    const auto value = wire.get<{rendered}>();")
        out.append("    const nlohmann::json encoded = value;")
        out.extend(comment(
            "Exact equality, not \"the fields I remembered to check\". The wire object "
            "above carries every property the spec declares, so a dropped field and an "
            "invented one both fail here.", "    "))
        out.append("    AXIAM_CHECK(encoded == wire);")
        out.append("")
        out.extend(comment(
            "And encoding is a fixed point -- a second pass changes nothing.", "    "))
        out.append(f"    const nlohmann::json again = encoded.get<{rendered}>();")
        out.append("    AXIAM_CHECK(again == encoded);")
        out.append("}")
        out.append("")

    # ---- Pass B: every enum, both directions -----------------------------
    enums = 0
    for name in schema_closure():
        rendered = pascal(name)
        if rendered not in ENUMS:
            continue
        values = enum_values(name)
        if not values:
            continue
        if rendered in STRING_ENUMS:
            ns = snake(rendered)
            out.append(f'AXIAM_TEST("management string enum {rendered} names every value, '
                       'and knows only those") {')
            for v in values:
                out.append(f'    AXIAM_CHECK(std::string({ns}::k{enum_value(v)}) == "{v}");')
                out.append(f'    AXIAM_CHECK(is_known_{ns}({ns}::k{enum_value(v)}));')
            out.extend(comment(
                "A value the spec copy does not list, and the empty string, are not known: "
                "they decode as themselves and are sent back unchanged (contract 1.60 "
                "\u00a734.2 P12.2 (b)).", "    "))
            out.append(f'    AXIAM_CHECK(!is_known_{ns}("__not_a_{ns}__"));')
            out.append(f'    AXIAM_CHECK(!is_known_{ns}(""));')
            out.append("}")
            out.append("")
            continue
        enums += 1
        fn = f"{snake(rendered)}_from_wire"
        out.append(f'AXIAM_TEST("management enum {rendered} maps every value both ways") {{')
        for v in values:
            member = f"{rendered}::{enum_value(v)}"
            out.append(f'    AXIAM_CHECK(to_wire({member}) == "{v}");')
            out.append(f'    AXIAM_CHECK({fn}("{v}") == {member});')
        out.append("")
        out.extend(comment(
            "An unrecognised value DECODES, to an enumerator of its own -- it is not "
            "reported, and it is not mapped to whichever known enumerator happens to be "
            "first (\u00a727.11 rule 1). Throwing here would fail the whole response the "
            "value arrived in, so one field of one record would take down the page it "
            "was on, including the records the caller did ask for.", "    "))
        unknown = f"{rendered}::{enum_value('unknown')}"
        out.append(f'    AXIAM_CHECK({fn}("__not_a_{snake(rendered)}__") == {unknown});')
        for v in values:
            out.append(f'    AXIAM_CHECK({unknown} != {rendered}::{enum_value(v)});')
        out.extend(comment(
            "The empty string, which no server value is -- for display only. Sending it "
            "is refused locally, with no request (\u00a732.2, contract 1.59 \u00a734.2 "
            "P12.2): the JSON hook every request body goes through throws.", "    "))
        out.append(f'    AXIAM_CHECK(to_wire({unknown}).empty());')
        out.append(f'    AXIAM_REQUIRE_THROWS_AS((void)nlohmann::json({unknown}), std::invalid_argument);')
        out.append("")
        out.extend(comment(
            "The JSON hooks must agree with the wire functions, or a model carrying "
            "this enum encodes differently from the enum itself.", "    "))
        first = f"{rendered}::{enum_value(values[0])}"
        out.append(f"    const nlohmann::json j = {first};")
        out.append(f'    AXIAM_CHECK(j.get<std::string>() == "{values[0]}");')
        out.append(f"    AXIAM_CHECK(j.get<{rendered}>() == {first});")
        out.append("}")
        out.append("")

    # ---- Pass C: re-scoping returns a NEW handle -------------------------
    scopes = 0
    for namespace, nsdef in REGISTRY["namespaces"].items():
        first_op = None
        for opname, op in nsdef["operations"].items():
            if not [p for p in op_params(namespace, op) if p["kind"] == "body"]:
                first_op = (opname, op)
                break
        if first_op is None:
            continue
        opname, op = first_op
        template = op["path"]
        scopes += 1
        args = []
        pre = []
        for prm in op_params(namespace, op):
            if prm["kind"] == "path":
                args.append(f'"{EXAMPLE_UUID}"')
            elif prm["kind"] == "query" and prm["required"]:
                args.append(query_example(prm))
        call_args = ", ".join(args)
        body = example_response(op)
        fixture_body = cpp_raw_string(json.dumps(body)) if body is not None else '""'
        status = "200" if body is not None else "204"

        # Both scopers, always. Testing only the one this route happens to substitute
        # would leave the other of the pair uncalled for every namespace -- 24 functions
        # nothing exercises -- and the inert case is worth an assertion in its own right:
        # an override for an identifier the route does not take must change nothing.
        rescoped = template.replace("{org_id}", OTHER_ORG).replace("{tenant_id}", OTHER_TENANT)
        expected_scoped = re.sub(r"\{[^}]+\}", EXAMPLE_UUID, rescoped)
        takes_either = "{org_id}" in template or "{tenant_id}" in template

        out.append(f'AXIAM_TEST("management {namespace}: re-scoping returns a new handle '
                   f'(§27.4 rule 3)") {{')
        out.append(f"    auto fixture = axtest::mgmt::signed_in_two({status}, {fixture_body},")
        out.append(f"                                              {status}, {fixture_body});")
        out.append("    auto mgmt = fixture.client.management();")
        out.append(f"    auto handle = mgmt.{method(namespace)}();")
        out.append("")
        out.extend(comment(
            "The re-scoped handle is a DIFFERENT object. On a management surface a "
            "handle that mutated in place would not merely read the wrong tenant -- an "
            "unrelated code path re-scoping a shared handle would WRITE to it.", "    "))
        out.append(f'    auto elsewhere = handle.in_org("{OTHER_ORG}")'
                   f'.for_tenant("{OTHER_TENANT}");')
        for line in pre:
            out.append("    " + line)
        out.append(f"    (void) elsewhere.{method(opname)}({call_args});")
        if takes_either:
            out.extend(comment("This route substitutes at least one of the two.", "    "))
        else:
            out.extend(comment(
                "This route substitutes NEITHER identifier, so the override is inert and "
                "the path is unchanged -- which is the assertion.", "    "))
        out.append("    AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) == "
                   f'"{expected_scoped}");')
        out.append("")
        out.extend(comment("The original still points where it did.", "    "))
        out.append(f"    (void) handle.{method(opname)}({call_args});")
        out.append("    AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) == "
                   f'"{expected_path(op)}");')
        out.append("}")
        out.append("")

    # ---- Pass D: client.<ns>() and client.management().<ns>() agree ----
    equivalents = 0
    for namespace, nsdef in REGISTRY["namespaces"].items():
        first_op = None
        for opname, op in nsdef["operations"].items():
            if not [p for p in op_params(namespace, op) if p["kind"] == "body"]:
                first_op = (opname, op)
                break
        if first_op is None:
            continue
        opname, op = first_op
        equivalents += 1

        args = []
        for prm in op_params(namespace, op):
            if prm["kind"] == "path":
                args.append(f'"{EXAMPLE_UUID}"')
            elif prm["kind"] == "query" and prm["required"]:
                args.append(query_example(prm))
        call_args = ", ".join(args)
        body = example_response(op)
        fixture_body = cpp_raw_string(json.dumps(body)) if body is not None else '""'
        status = "200" if body is not None else "204"

        out.append(f'AXIAM_TEST("management {namespace}: client.{method(namespace)}() and '
                   f'management().{method(namespace)}() are equivalent (§27.2 rule 4)") {{')
        out.append(f"    auto fixture = axtest::mgmt::signed_in_two({status}, {fixture_body},")
        out.append(f"                                              {status}, {fixture_body});")
        out.append("")
        out.extend(comment(
            "§27.2 rule 4: \"where an SDK offers both, the two MUST return equivalent "
            "handles\". Equivalent means the same request, not merely the same type -- so "
            "this compares the method and path each actually put on the wire.", "    "))
        out.append(f"    (void) fixture.client.{method(namespace)}()"
                   f".{method(opname)}({call_args});")
        out.append("    const auto direct_method = fixture.state->last().method;")
        out.append("    const auto direct_path = "
                   "axtest::mgmt::path_of(fixture.state->last().url);")
        out.append("")
        out.append(f"    (void) fixture.client.management().{method(namespace)}()"
                   f".{method(opname)}({call_args});")
        out.append("    AXIAM_CHECK(fixture.state->last().method == direct_method);")
        out.append("    AXIAM_CHECK(axtest::mgmt::path_of(fixture.state->last().url) == "
                   "direct_path);")
        out.append(f'    AXIAM_CHECK(direct_path == "{expected_path(op)}");')
        out.append("}")
        out.append("")

    out.extend(comment(
        f"§27.9: {models} models, {enums} enums and {scopes} namespaces are covered "
        "above.\n\n"
        "Counted from the test registry rather than restated as a literal on both "
        "sides -- a case dropped by a bad regeneration would still satisfy a "
        "tautology, and fails this instead."))
    out.append('AXIAM_TEST("the generated model suite covers every model, enum and namespace") {')
    out.append("    int round_trips = 0;")
    out.append("    int enum_maps = 0;")
    out.append("    int rescopes = 0;")
    out.append("    int equivalents = 0;")
    out.append("    for (const auto& test : axtest::registry()) {")
    out.append('        if (test.name.find("round-trips without losing a field") != std::string::npos) {')
    out.append("            ++round_trips;")
    out.append('        } else if (test.name.find("maps every value both ways") != std::string::npos) {')
    out.append("            ++enum_maps;")
    out.append('        } else if (test.name.find("re-scoping returns a new handle") != std::string::npos) {')
    out.append("            ++rescopes;")
    out.append('        } else if (test.name.find("are equivalent") != std::string::npos) {')
    out.append("            ++equivalents;")
    out.append("        }")
    out.append("    }")
    out.append(f"    AXIAM_CHECK(round_trips == {models});")
    out.append(f"    AXIAM_CHECK(enum_maps == {enums});")
    out.append(f"    AXIAM_CHECK(rescopes == {scopes});")
    out.append(f"    AXIAM_CHECK(equivalents == {equivalents});")
    out.append("}")
    out.append("")
    out.append("}  // namespace")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def build() -> dict[Path, str]:
    """Every file this generator owns, keyed by absolute path."""
    files = {
        MODELS_HPP: emit_models_header(),
        JSON_HPP: emit_json_header(),
        API_HPP: emit_api_header(),
        MODELS_CPP: emit_models_source(),
        OPS_CPP: emit_ops_source(),
        TEST_CPP: emit_test(),
        MODELS_TEST_CPP: emit_models_test(),
    }
    return {ROOT / path: text for path, text in files.items()}


def main() -> int:
    """Write (or, with ``--check``, verify) the generated §27 surface."""
    # Reject an unrecognised flag rather than ignoring it. The failure this
    # guards against is a CI job that means to VERIFY and instead REGENERATES
    # silently — a typo in the flag would turn the drift gate into a no-op that
    # reports success, which is the one outcome worse than no gate at all.
    unknown = [a for a in sys.argv[1:] if a != "--check"]
    if unknown:
        print(f"unrecognised argument(s): {' '.join(unknown)}", file=sys.stderr)
        print("usage: gen_management.py [--check]", file=sys.stderr)
        return 2

    check = "--check" in sys.argv
    files = build()

    if check:
        drifted = [p for p, text in sorted(files.items())
                   if not p.exists() or p.read_text() != text]
        if drifted:
            for path in drifted:
                print(f"out of date: {path.relative_to(ROOT)}", file=sys.stderr)
            print(
                "\nThe committed §27 surface disagrees with management-registry.json / "
                "openapi.json.\nRegenerate with `python3 scripts/gen_management.py` and "
                "commit the result.",
                file=sys.stderr,
            )
            return 1
        print(f"§27 surface is current ({len(files)} files).")
        return 0

    for path, text in sorted(files.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
