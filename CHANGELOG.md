# Changelog

All notable changes to the AXIAM C++ SDK are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Contract 1.77.

### Changed

- The contract artifacts and the generated management layer are at 1.77: 218 operations
  (`audit_logs().verify` and `verify_system` are new), with the new request and response members.
  A verification is not "verified" for one page, with `signing_enabled` false or with findings.
- Source change: `key_algorithm`, `validity_days`, the PGP key `algorithm` and
  `StepUpRequest::current_password` are `std::optional` now. Leaving one out needs AXIAM 1.10.0.

### Security

- **Breaking.** The reactor verifies an event over the body as received, not over a
  re-serialization: it must end in the `hmac_signature` member, hold one JSON object with no
  top-level name twice and an object as `payload`, and be at most 1,048,576 bytes and 128
  levels deep. A deeply nested payload could exhaust the stack (F-22), and events whose
  payload the server ordered or wrote differently were refused. The order is now size, depth,
  MAC, decoding, `key_version`, tenant, freshness, nonce.
- The reactor runtime survives every delivery, a throwing `publish_reply` included, and bounds
  the handler: one with a `timeout_ms` runs on its own thread and is no longer waited for after
  it. What it captures must stay alive until it ends. New `ReactorConfig::on_warning`.
- The sample reactor denies a `grant.pre_assign` whose `grantee_kind` it does not know.
- The vendored JSON library's exception no longer leaves the SDK. A caller string that is not
  valid UTF-8 is a `NetworkError` before any request, and an answer of the wrong shape reads
  as absent members (a decision: a denial).
- `batch_check` throws `NetworkError` when the answer does not hold one result per check,
  where it returned an empty or short vector.
- A `*_register_finish` response with text after a NUL is refused.
- Only a `resource_metadata_url` path that is `/.well-known/oauth-protected-resource`, or lies
  under it, is exempted by `is_metadata_document_request`; any other path stays protected.
- `IntrospectionResult` has `cnf` and `permissions` (§12.1). A token whose `cnf` is set is not a
  bearer token.
- **Breaking.** Path ids are UUIDs (§27.4 rule 2): every management `{..._id}` and `{id}`, and
  the UMA resource id, must be the whole hyphenated `8-4-4-4-12` form, or the call throws
  `std::invalid_argument` and nothing is sent. `{client_id}`, `{method_id}` and the export
  `{token}` stay text.
- The second factor (§2, §5.2 rule 4, §24.1, §25.1). `SecondFactorRequired` (an `AuthzError`)
  for `403 step_up_required` / `second_factor`; `AuthzError::reason_code()`;
  `webauthn_step_up_start()`; `SecondFactorProof` and `step_up_token` as optional arguments of
  `mfa_confirm`, `webauthn_register_finish`, `users.delete_mfa_method` and `users.reset_mfa`.
  The generated `FactorProof::totp_code` and `state_token` are `Sensitive`.
- **Breaking.** `require_access` takes only a UUID as the resource id; anything else, invalid
  UTF-8 included, is `std::invalid_argument("invalid_request: ...")` with no request (§11.2
  rules 3 and 16).
- Limits of a check (§11.2 rule 15): more than 100 checks in one `batch_check`, or an action or
  scope over 256 bytes, is a `NetworkError` before any request. The list is not split.
- The UMA Protection API calls send the PAT and no other credential: they carried the
  client's session cookies while it was signed in.
- **Breaking (ABI).** `SOVERSION` is 10 (`libaxiam_cpp.so.10`): public types grew. Rebuild.
- `sso_complete` takes the optional `callback_config_id` and `iss` (§12.1 rule 12e).
- **Breaking.** `https` only, for every address a request is sent to (§6): the base URL of
  `Client`, `JwksVerifier` and `RevocationFeed`, the SSF receiver's key source, and the
  endpoints OIDC and UMA discovery name, `mtls_endpoint_aliases` included. `http` remains for `localhost`, `127.0.0.0/8` and
  `[::1]`. An address that does not parse or has no host, such as `https://`, is refused too.
  `JwksVerifier` and `RevocationFeed` now throw `std::invalid_argument` where they took any
  string.
- ES384 (ECDSA P-384) is accepted beside EdDSA for access, ID, logout and security event
  tokens. The key's type decides the algorithm and the token's header must agree; a JWKS key of
  another type, curve or length, a point off the curve, or a contradicting `alg` is skipped.
- The revocation feed polls in the background in one flight, so a slow feed no longer holds
  guarded requests one after another (F-26). Only checks made before the first poll ends wait,
  at most 5 s (`HttpRequest::timeout_ms`, new). The held set ages out after the document's
  `ttl`; `Retry-After`, `ETag` and `max-age` are honoured; `set_report()` is new. The transport
  is now called from the feed's thread.
- **`login_opaque` stops after a logout (contract 1.77, §9 rule 9; TA-49).** After a `logout()`
  between its two requests it still sent the second one: `login/finish`, or the plaintext
  password of the fallback. Neither is sent now after a logout, a close or a later sign-in.
- **Tenant and organization ids across threads (TA-44).** On a client configured with slugs, a
  management call read the ids of the sign-in while another thread's sign-in or logout replaced
  them, and could put a torn or freed value in its path. They are now copied under the lock.
- **An id of the session goes out only under that session (§27.4 rule 3; TA-49, R-29).** A
  management call that took its organization or tenant id from the sign-in, and was overtaken by
  another sign-in before it was sent, named the first session's id under the second one's
  credentials. It now throws `AuthError` and sends nothing, and so does
  `opaque_enrollment_for_self`. An id of the handle or the configuration, and a refresh of the
  same session, are as before.

- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the SonarQube job, which holds an OIDC token, no longer runs `cmake` on the checkout;
  the compilation database comes from the coverage job and is checked first.

## [1.9.0] - 2026-12-31

### Added

- Apply the client-side clauses of contract 1.76

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  That re-vendor changed neither the SDK's API nor `CONTRACT.md`; the one below replaces both.

- Never run two manifest applies at once, and re-vendor CONTRACT.md

- Send the three text path parameters, and re-vendor CONTRACT.md

- Say that AXIAM asks before it signs a person out

- Describe contract 1.76 in the README, CHANGELOG and examples

- re-vendor contract 1.76 and regenerate the management surface

- re-vendor openapi.json and management-registry.json

### Fixed

- platform.health, platform.ready and cancel_delete need no session

- Send cancel_delete once, keep URL tokens out of errors, no bearer on discovery

- Refuse a broker port that is not a number; test that no redirect is followed

- Name only known schemes when a broker URL is refused

- Return the content of the two exports (contract 1.76)

- A missing organization or tenant id is a NetworkError

- Wipe the OPAQUE message copies the SDK releases

- Refuse what follows base64url padding, and padding in JOSE input

### Added: the management surface of contract 1.76 (AXIAM 1.9.0)

- Re-vendored `CONTRACT.md` (1.76), `openapi.json` and `management-registry.json`: 216 operations in
  30 namespaces. New are `email_templates()` (eight operations) and
  `privacy().get_oidc_consent_client()`; they need AXIAM 1.9.0 or later.
- New optional members: `tokens_valid_after`, `AccountLockReport::address_history` (personal data),
  `link_deletion_grace_days`, and `algorithm` on the passkey models, `WebauthnCredential` included.
- **Upgrade note, rebuild required** (SONAME `libaxiam_cpp.so.9`): `AccountLockReport`,
  `ComplianceReportEntry`, `CredentialResponse`, `MfaMethodResponse`, `DirectoryConfig`,
  `SetDirectoryConfig`, `UpdateDirectoryConfig`, `ServiceAccount`, `ServiceAccountResponse` and
  `WebauthnCredential` grew. Members assigned by name need no change.

### Changed: the two exports return their content (CONTRACT §27.8 "Raw bodies")

- `privacy().download_export()` and `tenants().export_audit()` return the body as a
  `std::string`, byte for byte. Before, both threw it away, which lost the personal export (its
  link works once).
- `download_export` is never retried (§16), and its `GET` goes on a fresh connection
  (`HttpRequest::single_use`, appended last). A `401` now refreshes once and sends it again, as
  for any operation; before, it was not replayed.
- **Upgrade note:** the two return types changed, so rebuild; the SONAME is the one this
  unreleased version already has.

### Fixed: a refused broker URL is no longer repeated in the error

- `amqps_endpoint()` put the whole URL, and so a password in it, into the `AuthError` for a URL
  it refused. The scheme is now named only when it is `amqp`, `http` or `https`.

### Fixed: three operations need no session (CONTRACT §27.4 rule 1)

- `privacy().cancel_delete()`, `platform().health()` and `platform().ready()` threw `AuthError`
  when the client had no session, so the owner of an account marked for deletion, who cannot sign
  in, could not cancel. They are sent now, with no credential.

### Fixed: single-use tokens in URLs, and discovery (CONTRACT §12.1, §16.2)

- `privacy().cancel_delete()` is no longer retried and goes on a fresh connection: a retry
  reported a used token although the first request had worked.
- The error of `cancel_delete`, `download_export` and `password_reset_context` no longer repeats
  a custom transport's text when that names the URL or the token.
- No bearer token goes with a request for a `/.well-known/` document.

### Fixed: a broker port that is not a number is refused (CONTRACT §8b)

- **Upgrade note:** `amqps_endpoint()` read the port with `atoi`, so `amqps://host:99x`
  connected to port 99. A port that is not a whole number from 1 to 65535, an empty one and
  text after a bracketed IPv6 host are now refused.

### Changed: the client-side clauses of contract 1.76

- `service_accounts().rotate_secret()` drops the device-login token the client holds when it belongs
  to the rotated account (CONTRACT §12.1). The rotation ends that token; before, the client went on
  sending it.
- A management path value of `""`, `"."` or `".."` throws `std::invalid_argument` before the request,
  as do such a UMA resource id and SSF stream id. `"."` and `".."` are dot segments, which the HTTP
  stack resolves, so the request could reach another route.
- `SetEmailTemplateRequest` has no default constructor: all three texts are required.
- `DirectoryConfig::to_input()` carries `link_deletion_grace_days`.

### Fixed: stricter base64url decoding (H-050)

- `base64url_decode` stopped at the first `=` and ignored what followed it. It now accepts no
  padding or correct padding at the end, and refuses anything else.
- A JWS part or JWK member with `=` padding is refused: JOSE base64url has none (RFC 7515 §2).
  This covers tokens, JWKS keys and security event tokens.

### Fixed: OPAQUE wipes more of its own copies (H-095, CONTRACT §23.4 rule 8)

- Finishing an exchange copied `KE3` or the registration record and released the copy unwiped;
  it is now moved. The client wipes its `KE1`, registration request, `KE3` and serialized request
  strings. Copies made by the transport, the JSON serializer while it grows, the library behind
  the ABI and the caller are not reached.

### Fixed: a missing organization or tenant id is a `NetworkError`

- A management call without the organization or tenant id it needs throws `NetworkError`, as
  CONTRACT.md §27.4 rule 3 asks, not its base class `AxiamError`.

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

## [1.8.0] - 2026-12-28

### Added

- `OpaqueEnrollment::to_management_model()` gives the type `management::CreateUserRequest::opaque`
  takes; the two had to be converted by hand.

- Manifests can bind one role to a subject on several scopes (contract 1.75, §27.6.1; RS-1):
  natural key `(subject, role, resource)`, plan entries per scope, `ChangeAction::Remove`,
  `ManifestBindingChange`, create-before-remove, `tenant_scope` carried or refused. `plan` reads
  every page of the lists it compares and refuses a binding on an ambiguous resource name.
- Post-quantum key exchange (contract 1.75, §6.2 rules 7 and 8; PQ-1): the REST transport also
  offers `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` after `X25519MLKEM768` where OpenSSL 3.5 has
  them, and `Client::Builder::prefer_strongest_kex` / `TlsConfig::prefer_strongest_kex` (off by
  default) lists `SecP384r1MLKEM1024` first.

- Convert an OPAQUE enrolment for user requests

- Vendor the final contract 1.75; client_ip and registration-token revocation

- Verify the v2 signature (H-131, CA-08)

- Bind one role on several scopes, assign before removing (RS-1)

- Offer the NIST hybrid groups and prefer_strongest_kex (PQ-1)

### Changed: an unnameable key-exchange group reads `"unknown"` (CONTRACT §6.2 rule 5)

- `negotiated_key_exchange_group()` answers `"unknown"` for a TLS connection whose group the TLS
  library cannot name, and replaces the name of an earlier connection. Before, it kept the earlier
  name or answered `std::nullopt`, which now means only that there was no TLS connection.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- A role manifest no longer carries an empty `tenant_scope` the server holds as an absent one, which
  would reach every tenant: the plan throws `ManifestError` before any write.

### Upgrade notes: tenant scope, OPAQUE and logout

- **An empty `tenant_scope` is now refused.** `roles().assign_to_user`, `assign_to_group` and
  `assign_to_service_account` throw `std::invalid_argument`, before any request, for an engaged,
  empty list. Before, the member was left out, which assigns the role for **every** tenant. Name at
  least one tenant, or leave the optional unset if every tenant is meant; check assignments made
  from a list that could be empty.
- **`login_opaque` now returns the pending MFA setup** (`mfa_setup_required` and `setup_token`), as
  `login` does; before, it threw `AuthzError` (§23.2).

### Changed

- Bump softprops/action-gh-release

- Timeouts a loaded machine does not reach, and checked test responses

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Server behaviour to know with AXIAM 1.8.0 (contract 1.75)

- Name the server version as AXIAM 1.8.0 or later

- Tolerate the link_offer of a refused sign-in (contract 1.75)

- Split the placeholder key so the private-key scan passes

- Describe what is sent once, device logout and public revocation

- Say what an interrupted change of inherit leaves behind

- Changelog and README for the session and verification fixes

- Name the organization in the acting-tenant sign-in

- Name the NIST hybrids in the key-exchange summary (PQ-1)

### Fixed

- A challenge or a required MFA setup answered after a newer sign-in had been adopted is an
  `AuthError`, not a result.
- `logout()` empties the cookie jar completely: the federation binding cookie is no longer carried
  into the next session.
- After a failed refresh, `logout()` sends nothing when no access token is held.
- With a transport of your own (one cookie store), `logout()` no longer sends its refresh or logout
  once a newer sign-in has replaced the cookies; it throws `AuthError`.
- A `Set-Cookie` with a very large `Max-Age` no longer overflows the expiry computation; the value
  is capped at 400 days.

- The refusal of a second scope by an older server now names AXIAM 1.8.0 or later in the
  apply report, as the documentation says.

- `revoke` works for a public client: with no secret configured it sends `client_id` alone.
- `mfa_enroll`, `resend_own_verification` and `webauthn_register_start` refresh once on a `401` and
  are sent again.
- The reactor no longer drops a valid reply because a new wall-clock second started while the
  handler ran, and it no longer answers a handler that overran its `timeout_ms` within one second.
  The budget is measured on a monotonic clock from receipt.
- A tenant switch made while `check_access` was starting can no longer store the new tenant's
  decision under the old tenant's memo key.
- A `401` that arrives after another call has already refreshed replays the request without a second
  refresh (§9 rule 6(d)).
- `plan` and `apply` no longer update, or bind a role to, a resource of the same name under
  another parent. A binding on a declared resource is no longer refused because a namesake exists
  elsewhere in the tree.
- `Page::next_request()` continues at the page's offset plus the rows received. It stepped by the
  requested limit, so a walk with a limit over 200 (the server's cap) skipped rows.
  `PageRequest::next()` is unchanged and is right only for limits up to 200.
- The group list no longer drops OpenSSL's other default classical groups (X448, P-521, ffdhe).
- `post_quantum_kex_available()` is decided at run time alone: a binary built against OpenSSL
  headers older than 3.5 no longer answers `false` when it runs on 3.5.

- Report a key-exchange group that cannot be named as "unknown"

- Review findings (carried empty tenant scope, late-challenge test)

- Refuse late answers and an empty tenant scope, empty the jar at logout

- Only a 204 is success; a refused refresh is an error (contract 1.75)

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke a token

- Log out a device credential without a request

- Refresh the account operations once on a 401

- Send a password or a single-use proof once

- Measure the reactor dispatch budget on a monotonic clock

- Adopt a sign-in only if it is the latest and set a session cookie

- Refuse a code exchange answered without an id_token

- End a device or CIBA poll on every session change

- Read the memo key tenant together with the session mark

- Do not refresh a second time for a late 401

- Identify a manifest resource by its name and its parent

- Walk a paginated list by the rows received, not the limit asked for

- Give each session its own state, and end it on any change

- Keep a request in its own session, and end it on any logout

- One audience with a metadata URL, and no check without a subject

- Check sid and sub as sent, and a SET's nbf

- Keep a reactor nonce through the last second it is fresh

- Let no exception unwind through libcurl

- Accept fractional times and round them against the token

- Require an ID token sub, range check server integers

- One range check for every time claim

- Refuse two entities of one kind with one natural name (RS-1)

- Send the organization on password sign-ins

- Refuse an empty AMQP signing key (#1002)

- Range check signed times on every token path

- Refuse a SET outside the replay window (H-116)

- Let the JWK decide the signature algorithm (CA-07)

- Require a guard audience and refuse permission tokens (H-059)

- Deprecate the cookie extractor that cannot check CSRF (H-043)

- Apply the CSRF double-submit check in the cookie extractor (H-043)

- Refuse a token with no subject in the authenticator (H-045)

### Added: the rest of contract 1.75

- `client.management().oauth2_clients().revoke_registration_token()` (H-063). A second revocation
  succeeds; an unknown token throws `NotFoundError` and a used one `ConflictError`.
- `TokenExchangeParams::client_ip`, sent as `axiam_client_ip` only when given (§15.2 rule 11).
- `previous_status` on a lock report, `revoked_at` on a registration token,
  `previous_secret_expires_at` on a webhook, `manages_accounts` on a federation configuration.
  A federation listing from a server up to 1.7.1 decodes, with the new members at their defaults.
- **Upgrade note, rebuild required** (SONAME `libaxiam_cpp.so.8`, unchanged since it was set for
  contract 1.75): request structs and `TokenExchangeParams` gained members. Code that
  initialises a generated request struct positionally must be checked; designated or named
  member assignment needs no change.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `logout()` now throws when the refresh it needs is refused with `401` (before: it
  returned), and for any answer of the logout other than `204`. The client is cleared either way.
  After an exception, do not tell the person that they are signed out.
- A refresh already on the wire that is answered `401` no longer ends the call: the logout is sent
  once with the access token held, and success is its `204`.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value, and an empty `v1` or `v2` is a signature that
  matches nothing; neither refuses the header any more. Only spaces and tabs are removed around keys
  and values. The 40 shared vectors are vendored.
- The README deduplication example answers `503` for a delivery still in progress, not `200`.

### Fixed: the §27 generator matches the pagination fix

- `scripts/gen_management.py` still wrote the old `Page::next_request()`, so the drift check failed
  and a regeneration would have undone the walk-by-rows-received fix. The generator now writes it.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest().apply` counts that as removed, for a `Remove` and for the first half of an `Update`,
  and goes on; other errors are reported as before. Only AXIAM's own `404` (a JSON object whose
  `error` is `not_found`) counts: a proxy's page or an empty body fails the step. If the assign then
  fails, the message says that the previous assignment was already gone and the subject holds no such
  binding. A direct `roles().unassign_from_*` call still
  throws `NotFoundError`.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `webhook::verify` checks the `v2` signature, which covers the delivery id and the event type, when
  `Options::delivery_id` and `event_type` are both set. With a `v2` present, a wrong `v2` is refused
  whatever `v1` says.
- New: `Options::require_v2` (off by default), `Event::signature_version`, enum `SignatureVersion`.
  Members were added at the end of `Options` and `Event` (covered by ABI 8). A header with only `v2`
  is accepted.
- **Behaviour changes:** unsigned header values are no longer returned: after `v1` (every server older
  than AXIAM 1.8.0) `delivery_id` is empty and `event_type` is the body's `event` member, which
  **may be empty** (AXIAM's user events have no such member; do not read `X-Axiam-Event` instead,
  upgrade the server first). A stale
  delivery is now reported as stale before its signature is checked.
- Deduplicate on webhook plus `delivery_id` from a `v2` result only: claim it atomically with a
  short lease, extend to at least 24 hours after the work succeeded, release it on failure.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `require_v2` on.

### Upgrade notes

- **Breaking: `apply` now removes role assignments.** For each role a group's or service account's
  `roles[]` names, the list is complete: an assignment of that role on a scope the manifest does not
  list (tenant-wide or a resource), a hand-made one included, is unassigned. Run `plan` first and
  read its `remove` lines; list every scope you want to keep. **Moving a role, or giving it a second
  scope, needs AXIAM 1.8.0 or later**; an older one answers `409` and
  `apply` stops with the old assignment in place. This SDK release must not be published before that
  server release.
- **Source: `ChangeAction` gained `Remove`** (check exhaustive `switch`es), and a plan now holds one
  entry per role binding (`PlannedChange::binding`); a subject's own entry is `Update` only when its
  description differs.
- **The shared library's ABI is 8** (`libaxiam_cpp.so.8`): rebuild against the new headers.
- **An empty reactor signing key is now an error.** `reactor_serve`, `reactor_verify_event` and
  `reactor_build_reply` throw `std::invalid_argument`; set `ReactorConfig::signing_key` to the
  tenant's AMQP subkey (check that the variable you read it from is set).
- **The SSF receiver refuses SETs older than its replay window (seven days by default) or dated
  more than 300 s ahead.** Run it on a host with a synchronized clock. A custom `ReplayStore` is now
  given `replay_window + 600 s` and must keep a `jti` that long.
- **`logout()` now throws when the server refuses it or cannot be reached** (§9 rule 9); before,
  it swallowed the error. The local session is gone either way, so catch and log it.
- **After `logout()`, authenticated calls throw `AuthError` without a request** until the next
  sign-in, and the cookie jar is emptied, by `close()` too.
- **Each session has its own cookie jar, and only `logout()` waits.** A sign-in no longer waits for
  a `refresh()` on the wire; `logout()` does (bounded by the request timeout), to send what that
  refresh rotated. A refresh, request, retry or manifest `plan`/`apply` overtaken by a sign-in,
  logout or `close()` throws `AuthError`, and so does a `device_login` or `ciba_await` poll.
  `close()` waits for nothing. A login that a logout or `close()` overtook throws and signs nobody in.
- **`logout()` may now send a refresh.** With an expired access cookie, or after a `401`, it
  refreshes once for itself and then logs out; a refresh the server refuses with `401` is a failed
  logout (`AuthError`), not a success.
- **A `200` sign-in answer that is not a JSON object now throws `NetworkError`** and leaves the
  previous session in place; before, `login()` returned an empty result.
- **A management call answered `401` now refreshes once and is sent again** (§9 rule 1), writes
  included: the server refused the first one.
- **Source (custom transports): `HttpRequest` gained `cookie_jar`.** A transport of your own may
  ignore it and keep one cookie store, as before; then a late answer of an earlier session can
  still write into that store, and clearing it stays your job.
- **`resource_metadata_url` needs exactly one audience**, `require_access` refuses an identity with
  an empty `user_id`, a logout token with an empty or non-string `sid`/`sub` is refused, and so is a
  SET whose `nbf` is more than 300 s ahead.
- **Breaking: a `TokenAuthenticator` without an audience no longer starts.** The constructor (and
  `make_authenticator`) throws `std::invalid_argument`. Set
  `AuthenticatorOptions::expected_audience = "axiam:user"` (`"axiam:m2m"` for a server that serves
  machines), or several in `expected_audiences`; or set `accept_any_tenant_audience = true`, which
  admits an access token minted for any audience of the tenant.
- **Breaking: UMA permission tokens (RPTs) are now refused with `401`.** A UMA resource server sets
  `accept_permission_tokens = true` beside `expected_audience = "axiam:user"`; its identities then
  carry `AxiamUser::permissions`, which `require_access` enforces, and `require_role` /
  `require_scope` refuse.
- **`manifest` matches a resource by name and parent** (§27.6 rule 2), not by name alone. A
  resource declared without `depends_on` is a root: if the server holds that name only under a
  parent, `plan` now shows a create, so declare the parent chain first and read the `plan`. Two
  server resources of one name under one parent, and two declarations of one, are refused.
- **An in-place tenant switch ends a `device_login` or `ciba_await` poll** with `AuthError`, and a
  poll answered after a sign-in, logout, `close()` or switch no longer returns its tokens.
- **`oidc_exchange` refuses a token response without an `id_token`** (`OidcValidationError`, reason
  `id_token_missing`) and returns none of its other tokens. It succeeded before, with no nonce,
  signature or audience checked.
- **A sign-in that completes after a later-started one has signed the client in throws `AuthError`**;
  before, the last one to finish won.
- **With the bundled transport, a sign-in answered `200` without a live session cookie throws
  `AuthError`** and leaves the previous session in place.
- **A request that carries `current_password` or a single-use proof is no longer refreshed and sent
  again after a `401`**: the `401` is thrown, and a wrong password is counted once.
- **`logout()` with the `authenticate_device()` credential sends nothing and succeeds**; before, it
  threw on the server's `401`.

### Security

- A refresh still in flight can no longer put an earlier session's cookies back after a sign-in,
  logout or close, and a late `401` or §16 retry is not repeated under another account (§9 rule 8).
- `logout()` and `close()` clear every cookie, the CSRF token and any device token (§9 rule 9).
- The session matrix (§9 rules 8 to 10, §17.1 rule 9): one cookie jar per session; a late logout
  answer leaves a newer sign-in alone; an answer of an earlier session is never memoised; a manifest
  `plan`/`apply`, a §16 retry and a device or CIBA poll stop when the session changes; `close()` no
  longer races a call in progress on the transport.
- After a federation SSO or handoff sign-in `has_session()` is true, so management calls and the
  401 refresh work; every sign-in without a `user` object now takes the tenant and organization from
  the access token instead of keeping the previous account's.
- The curl callbacks no longer let an exception unwind through libcurl; the transfer is aborted and
  reported as `NetworkError`.
- A reactor nonce is kept through the last second at which its event is still fresh.
- The `require_access` overload with a `UmaChallenger` mints no ticket when AXIAM could not be
  reached (`authz_unavailable`).
- A permission entry's `exp` is judged on `AuthenticatorOptions::now` (`AxiamUser::now`).

- A guard now states its audience and refuses a UMA permission token (contract 1.75,
  §10.1 rules 6 and 14, §11.2 rule 12). New: `AuthenticatorOptions::{expected_audiences,
  accept_any_tenant_audience, accept_permission_tokens}`, `AxiamUser::{permissions,
  permissions_leeway, is_permission_token(), is_permitted()}`.
- An empty AMQP signing key no longer verifies messages anyone can sign (contract 1.75, §8
  rule 1).
- A captured SET is no longer accepted again after the replay window (contract 1.75, §32.7
  steps 8 and 9; H-116): `iat` is range checked and the `jti` outlives it. `iat` may now be any
  number from 0 to year 9999, fractions included. New: `ssf::kSetFutureSkew`, `ssf::kReplayMemoryMargin`.
- A JWKS key whose `alg` member is not `EdDSA` (`""`, `null` and a non-string included) no longer
  verifies anything, on the access, ID, logout and SET paths (contract 1.75, §12.4 rule 1;
  CA-07). A key with no `alg` member still does, and an entry of an unknown type is ignored.
- Every time claim of an access, ID, logout token and SET (`exp`, `nbf`, `iat`, and `exp` in a
  permission entry) must be a number from 0 to year 9999, and is judged before any time is
  compared. Fractions are accepted (RFC 7519) and rounded so that a token never lives longer:
  `exp` down, `nbf` and `iat` up. A logout token's `nbf` is now honoured. Introspection reports an
  unusable value as absent.
- An ID token needs a non-empty string `sub`; one without is refused with `OidcValidationError`
  (`invalid_signature`, the catch-all of the closed reason vocabulary).
- A server number no 64-bit integer holds is never converted (undefined behaviour): a model decode
  refuses it, and `expires_in` or a page `total` reads as absent.
- The UMA examples now run: the resource server signs in as a service account and authenticates the
  caller; the client passes a tenant UUID to the ticket grant.

- `TokenAuthenticator` refuses a token whose `sub` is missing or empty, instead of returning an
  identity with an empty `user_id`.
- The cookie extractor now applies the CONTRACT §3a double-submit check. New overload
  `TokenAuthenticator::token_from_cookie_header(cookie_header, method, csrf_header)`: it throws
  `AuthzError` (403) when a method other than `GET`, `HEAD` or `OPTIONS` has no `X-CSRF-Token`
  equal to the `axiam_csrf` cookie. **Upgrade note (breaking behaviour, same signature):** the
  one-argument form now returns `std::nullopt` for every header, because it cannot tell a read from
  a write. Cookie sessions must move to the new overload and map `AuthzError` to 403; bearer
  requests are unaffected.
  The one-argument form is now marked `[[deprecated]]`, so each remaining call is reported at compile
  time (an error in a build that turns warnings into errors).

## [1.7.1] - 2026-12-22

### Changed

- Maintenance release — no notable changes since v1.7.0.

## [1.7.0] - 2026-12-21

### Changed

- Contract 1.74 (§34.18): re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` (206 operations across 29
  namespaces, was 202) and regenerated the §27 layer. **Source-breaking:** `UsersApi::list_roles()` now returns
  `std::vector<UserRoleAssignment>` (was `RoleAssignment`; adds `source`, `group_id`, `group_name`), and
  `OidcAuthorizeResponse` / `OidcCallbackResponse` gain required members (`state`, `external_account`), so aggregate
  initialisation of them breaks. **Behaviour-breaking:** `users.update` may now answer `409` and `400` (own-email change
  without `current_password`), and a refused sign-in is uniformly `401` "invalid credentials". New: `users.list_lock_reports`,
  `get_lock_report`, `resolve_lock_report`, `invite_provider_link`; an optional trailing `current_password`
  (`Sensitive<std::string>`, §5.2 rule 4) on `users.delete_mfa_method`, `users.reset_mfa` (body sent only when given; the
  generator overrides the registry's `untyped`), `Client::mfa_confirm()` and `Client::webauthn_register_finish()`
  (both source-compatible). §38 posture row: C++ | not bound | not bound | MUST (invitation) -- implemented.
- CI: the docs workflow now publishes to `gh-pages` from a job under the `docs` environment, so required reviewers and a `v*` deployment-tag rule configured in repository settings gate the force-push (O-6).
- Contract 1.73: re-vendored `CONTRACT.md` at the server's 1.73, which adds §6.3 (TLS 1.3 minimum, see
  Security; §34.17). This SDK conforms to §34.17 (a), (b) and (d), and records the (c) exception for a
  caller-supplied transport in the README.

### Security

- **The OPAQUE loader ignores its environment in a set-user-ID program.** `AXIAM_OPAQUE_LIBRARY`
  and `LD_LIBRARY_PATH` are read with `secure_getenv()` (glibc) or behind `issetugid()` (BSD,
  macOS), so a set-user-ID or set-group-ID program never lets the invoking user choose the
  library `dlopen()` loads (SonarQube S2083/S5334 review).

- **Contract 1.73 (CONTRACT.md §6.3): TLS 1.3 minimum.** Every libcurl handle the bundled transport
  creates sets `CURLOPT_SSLVERSION` to `CURL_SSLVERSION_TLSv1_3`, so a TLS 1.2-only peer is refused
  rather than negotiated down; the floor is per handle, has no opt-out, and leaves the §6.2 group
  preference unchanged. A failed transfer's `NetworkError` now carries libcurl's detail (for a refused
  peer, OpenSSL's "protocol version" reason). The OpenSSL probe behind `post_quantum_kex_available()`
  uses a TLS 1.3-only context too. Requires libcurl ≥ 7.52.0 (SonarQube cpp:S4423).
- CI: workflow-level `GITHUB_TOKEN` permissions are read-only in `sdk-ci-cpp` and `docs`; only the
  release and gh-pages publishing jobs get `contents: write` (githubactions:S8233). The apt.llvm.org
  source is added directly with a fingerprint-checked signing key instead of running a downloaded
  `llvm.sh` as root (S6506), and `conan` is installed pinned and wheel-only (S8544, S8541).
- **The OPAQUE library is never handed to `dlopen` by bare name on macOS (SB-31,
  audit lead N27).** With `AXIAM_OPAQUE_LIBRARY` unset, `DynamicNative::open` was
  given `libaxiam_opaque_ffi.dylib` as a leaf name, leaving dyld's search — which may
  include the working directory — to pick the image that later receives the password.
  On macOS the only default is now `libaxiam_opaque_ffi.dylib` beside the image that
  holds this SDK, by absolute path; with neither that file nor the variable, OPAQUE
  reports unavailable. Linux keeps the loader's search, which reads the working
  directory only through an empty or relative `LD_LIBRARY_PATH` element (refused
  below) or a relative `DT_RUNPATH`/`DT_RPATH` in the host binary (the deployer's).
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform. A relative
  value was resolved against the working directory; it is now refused and OPAQUE
  reports unavailable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as
  the working directory, so the bare name could find a planted library. OPAQUE then
  reports unavailable, naming both variables. The SDK-directory helper also refuses a
  non-absolute `dli_fname`.
- **Upgrade note (macOS):** a library installed only on dyld's default search path
  (for example `/usr/local/lib` while the SDK lives elsewhere) is no longer found;
  set `AXIAM_OPAQUE_LIBRARY` to its absolute path.

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.1.

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 (CONTRACT.md §6.2): post-quantum key exchange.** The bundled libcurl transport offers
  `X25519MLKEM768` as its first key-exchange group (key shares for it and X25519; X25519, P-256 and P-384
  still offered) when the loaded libcurl runs on OpenSSL 3.5 or later -- set per easy handle through
  `CURLOPT_SSL_EC_CURVES`, never through global OpenSSL state, and never required. Below that floor the
  stack's classical defaults apply and nothing fails. New capability query `axiam::post_quantum_kex_available()`
  / `Client::post_quantum_kex_available()` (`PostQuantumKexAvailability{ rest }`; `false` for a caller-supplied
  transport), `CurlTransport::offers_post_quantum_kex()`, and the rule 5 diagnostic
  `Client::negotiated_key_exchange_group()` / `CurlTransport::negotiated_key_exchange_group()`. New
  `tests/test_contract_170.cpp` (hybrid-only, X25519-only and no-global-state tests against local TLS 1.3
  servers); CI installs Go so the hybrid-only server also runs on the OpenSSL 3.0 legs. No public type
  changes size or layout, so the ABI version is unchanged.

- Offer X25519MLKEM768 first on the REST transport (contract 1.70 §6.2)

### Changed

- Bump softprops/action-gh-release

- re-sync CONTRACT.md at contract version 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 (CONTRACT.md §34.15): ECDSA P-384 and P-521 keys.** `CONTRACT.md`, `openapi.json`
  and `management-registry.json` are re-vendored and the §27 surface regenerated: `KeyAlgorithm`
  gains `EcdsaP384` and `EcdsaP521`, accepted by every request builder that takes one
  (`ca_certificates.generate`, the tenant signing CA / intermediate routes, `certificates.generate`)
  and decoded on every `key_algorithm` read. Decoding stays open -- an unrecognised value is
  `KeyAlgorithm::Unknown`, not a failed response -- and `Unknown` is still never sent (§34.4 R-22).
  A §6.1 client identity may be a PEM PKCS#8 P-384 or P-521 key, and a P-384 / P-521 server chain
  trusted through `with_custom_ca` verifies (OpenSSL handles both). `EcdsaP384` is the value for a
  `Server` certificate a browser will validate. New `tests/test_contract_171.cpp`, including a
  real P-384 and P-521 mTLS handshake. The generator now keeps a Markdown table in a spec
  description on separate lines instead of reflowing it into prose.

- Contract 1.71 ECDSA P-384 / P-521 tests, posture and ABI 7 (§34.15)

### Changed

- **`AXIAM_SOVERSION` is now 7 (`libaxiam_cpp.so.7`).** The two new `KeyAlgorithm` enumerators sit
  ahead of `KeyAlgorithm::Unknown`, which renumbers it; a binary built against an earlier header
  must be rebuilt. The package version is unchanged.

- re-vendor contract 1.71 and regenerate KeyAlgorithm (§34.15 a-c)

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

### Fixed

- Key the oidc_refresh single-flight on tenant and token (#94)

- Publish oidc_refresh outcome before vacating its flight (#93)

- OI-40 review round 2 (axiam#883)

- OI-40 review round 1 (axiam#883)

- Bounded JWKS stale-if-error (OI-40, axiam#883)

- Build the client before starting the TLS test's server thread (OI wave B, round 2)

- purpose-claim pin, rule 11(e)/(f) wording, roles-claim exclusions, TLS test join (OI wave B, round 1)

- Implement CONTRACT §11.2 rule 11 in full, pin 1.69 logout-token kid (OI-18, #89, axiam#880)

- Deterministic bad-signature test, accurate conformance line (wave 3, round 4)

- SOVERSION 6, distinct rule 10/12 messages, unchecked primitive renamed, docs (wave 3, round 2)

- non-throwing JWT parsing and access-token rules 10-12 (SA-28, C4/N14)

### Security

- **JWKS cache review round (OI-40, axiam#883).** `JwksVerifier`'s `cache_ttl` is now
  `std::optional<std::chrono::seconds>` (default unset; a source- but not ABI-compatible change to the constructor, which also gained a trailing `TelemetryHook` parameter): a configured TTL wins over an advertised
  `max-age` (both clamped to 300 s), and a clamped configured TTL emits one `config_clamped`
  event through the new optional `TelemetryHook` constructor parameter. The JWKS fetch is
  single-flight and runs with the state lock released, so a verification with a usable held set
  never waits for a slow fetch. A `304` counts only for a conditional request, every refresh
  (successful or not) holds off the next TTL-driven one for 60 s (`max-age=0` is no longer one
  fetch per verification), and a cooldown deadline more than 60 s ahead (clock stepped back)
  counts as expired.
- **JWKS cache: bounded stale-if-error (CONTRACT.md §12.4 rule 2, contract 1.69, D-10;
  axiam#883).** `JwksVerifier` measures cache age from the last *successful* fetch (a `200`
  with at least one usable key, or a `304` to the conditional `If-None-Match` request). A
  failed refresh (transport error, other status, non-JWKS body, or an empty key set) no longer
  replaces or empties the held keys and never moves the anchor; held keys verify until exactly
  TTL + 300 s after the anchor, after which every token is refused until a fetch succeeds. An
  unknown-`kid` refresh that fails refuses that token, keeps the held set and counts toward the
  re-fetch window. The TTL is clamped to at most 300 s (constructor argument or
  `Cache-Control: max-age`). Previously an empty `{"keys":[]}` answer replaced the set and held
  keys had no upper bound. A `keys` array with no JWK object (`[{}]`) is not a JWKS document and is a failed refresh too; the failure window also applies to a cold cache; an ETag with a control character or over 256 bytes is never echoed; a clock moving backwards makes a refresh due. New `kJwksMaxTtlSeconds` / `kJwksMaxStaleSeconds` constants.

- **C4 — a hostile token header or JWKS member can no longer throw a vendored
  exception.** `JwksVerifier::verify_with_reason` (and so `verify_signature_only_unchecked`,
  `Client::verify_logout_token` and ID-token validation) now requires the JOSE header to be
  a JSON object, reads `alg` and `kid` only when they are strings, and maps any
  `nlohmann::json::exception` to `invalid_alg`. `TokenAuthenticator::try_authenticate`
  now also catches `std::exception` and returns `nullopt`, as documented. A JWKS member
  whose `kty`, `crv`, `kid` or `x` is not a string is skipped, so `{"keys":[{"kty":1}]}`
  yields zero keys instead of throwing from `refresh_keys()`.
- **N14 — the guard no longer accepts AXIAM's MFA-challenge and WebAuthn-state JWTs as
  access tokens (CONTRACT §10.1 rules 10–12, contract 1.68).** `TokenAuthenticator`
  now refuses a token whose `typ` header is present and is not `at+jwt`, a token with a
  `purpose` claim, and a token with no `kid`. New
  `JwksVerifier::verify_access_token_signature_unchecked()` applies the header rules (an
  expert primitive: it validates no claim and is not a guard; use `TokenAuthenticator`);
  the ID-token and logout-token paths do not apply rules 10–12. A refusal under rule 10 or
  12 now reports `token typ is not at+jwt` / `token has no kid` (new
  `JwtVerification::detail`) instead of a signature error.
- **§11.2 rule 11 in full (contract 1.68; CPL-R1-6).** `require_role` now refuses a `roles`
  claim that is not a JSON array of strings (`["admin", 7]`, `["admin", null]`, a string, an
  object, `null`): `TokenAuthenticator` keeps no partial list from it. `AxiamUser` gained
  `roles_claim_present`, so an absent or malformed claim (`false`) stays distinct from `[]`
  (`true`, empty `roles`), and `scope`, the token's `scope` claim. New `require_scope` (rule 11(d))
  splits `scope` on single spaces and compares whole entries (`administrator` does not satisfy
  `admin`); `has_scope` is its predicate. Rules 11(e) and 11(f) are documented on `require_role` and in the
  README: the claim's shape and lifetime, and that the application must request the `roles` scope. The README no longer carves §11.2 rule 11
  out of its conformance statement. A hand-built `AxiamUser{id, tenant, {roles}}` keeps working
  and counts as having a `roles` claim.
- **Contract 1.69 (axiam#880): the logout-token `kid`.** `Client::verify_logout_token` already
  selected the key by `kid` and refused a token without one (`unknown_kid`); this release pins it
  with a server-shaped test (header exactly `alg`, `typ: logout+jwt`, `kid`; a two-key JWKS whose
  signing key is not first), a kid-less and an unknown-`kid` refusal, and a test that §10.1 rules
  10 and 11 stay off the logout-token and ID-token paths. A logout token from a server older than
  1.69 carries no `kid` and is refused. README conformance statement moved to 1.69; `CONTRACT.md`
  re-vendored at 1.69.
- OPAQUE: `opaque::start_registration`, `start_login` and both `finish` calls reject a
  password with an embedded NUL (`std::invalid_argument`) instead of silently truncating it
  at the C ABI.
- **`oidc_refresh` publishes its outcome before vacating its single-flight slot (CONTRACT.md §9
  rule 6a; #93).** The flight used to be erased before the result was set, so a caller
  presenting the same refresh token in that gap started a second wire call: a replay of a
  rotated token, which from contract 1.65 ends the session. The slot is now vacated after
  publication, identity-checked (rule 6c) so a lagging attempt never erases a newer leader's
  entry; a caller arriving after the slot is vacated still refreshes for itself (rule 6d).
- **`oidc_refresh` single-flight keyed on tenant and token (CONTRACT.md §9 rule 7; #94).** The
  key was a digest of the refresh token alone, so the same token for a different tenant joined
  another tenant's flight and took its outcome. It is now a SHA-256 digest of the resolved
  tenant UUID (explicit argument or the client's default, resolved once before the lookup and
  canonicalised to lower case, the same value then sent on the wire) and the token; the
  default tenant passed explicitly, omitted or in upper case is still one flight and one wire
  call, and `scope` is not part of the key.

### Changed

- **Behaviour change for integrators (migration note).**
  - Access tokens minted by a server older than contract 1.67 carry `typ: JWT` and are now
    refused by `authenticate()` / the guard; their holders refresh and receive an
    `at+jwt` token (at most one access-token lifetime, 15 minutes by default). Roll the
    server upgrade out before, or together with, this SDK.
  - A token with no `kid` is no longer accepted on the access-token path, and a JWKS
    member without a string `kid` is skipped on every path.
  - A password containing a NUL byte now fails fast instead of authenticating as its
    truncated prefix; re-enrol users whose passwords were set that way.
- Re-vendored `CONTRACT.md` (1.69), `openapi.json`, `management-registry.json`
  from `ilpanich/axiam` (`opaque-test-vectors.json` was already identical); regenerated the §27 management surface.

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- A different token inside the publish-before-vacate window refreshes for itself (#93)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md for the contract 1.69 §8 correction

- re-vendor CONTRACT.md, openapi.json and the management registry

### Binary compatibility

- **`AXIAM_SOVERSION` is now 6 (`libaxiam_cpp.so.6`).** `AuditLogEntry` gained
  `organization_id` in the middle of the struct, `JwtVerification` gained `detail` and
  `AxiamUser` gained `roles_claim_present` and `scope`, so all three change size and layout.
  1.4.0 is unreleased, so the §11.2 rule 11 change to `AxiamUser` does not bump the SOVERSION
  again: it stays 6. Rebuild anything compiled against 1.3.x or earlier; code that
  aggregate-initialises `AuditLogEntry` by position must now name the new member.

## [1.3.1] - 2026-11-11

### Changed

- Bump softprops/action-gh-release from 2.6.2 to 3.0.4

- Bump actions/checkout from 4.4.0 to 7.0.1

- Configure Dependabot ecosystems and least-privilege workflow tokens

- Potential fix for code scanning alert no. 1: Workflow does not contain permissions

- Fix formatting in dependabot.yml

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.66 (§34.10; no new operation, **no API change**). `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored byte for byte from ilpanich/axiam (`openapi.json` spec digest
`sha256:09419a6e…656e`; the registry changes only in that digest, and `scripts/gen_management.py --check`
reports the committed §27 surface current). The README states conformance at contract 1.66.

Contract 1.65 (§34.9). `CONTRACT.md`, `openapi.json` (info.version 1.2.0) and
`management-registry.json` are re-vendored byte for byte from ilpanich/axiam `d93976b` (`CONTRACT.md` as amended 2026-10-31; the other two unchanged) (this SDK
vendors no `proto/`); `scripts/gen_management.py` was re-run. The README states conformance at
contract 1.65 with §37. The release number is the maintainer's.

### Added

- Test (§12.1 rule 12b's required confirmation, contract 1.66): against the real libcurl transport, the
  `Set-Cookie: axiam_fed_bind=…` of an `sso_start` response is presented on the following `sso_complete`
  from the same `Client`, and absent from a second `Client`'s (`tests/test_integration_curl.cpp`). It
  passed with no SDK change: the §4 jar already carries the browser-binding cookie.
- **Native sign-in with a provider ID token** (§37): `Client::login_with_provider_id_token(provider,
  id_token, nonce, scopes = {}, resource = nullopt, tenant_id = nullopt)`, the free function
  `native_nonce()` and the `ProviderNonce` type (`raw` is `Sensitive<std::string>`, `hashed` is a
  lower-case SHA-256 hex string). One form `POST /oauth2/token`, never retried, the raw nonce and the
  provider token never logged or stored, no `openid` added, ID-token validation under §12.4 with the
  raw nonce. `kProviderIdTokenGrantType` names the grant.
- **`idp_hint`** on `oidc_begin` (emitted once as `axiam_idp_hint`) and on `oidc_par` (pushed in the
  body, never on the redirect), as new overloads; empty or over-256-byte values throw
  `std::invalid_argument`. The `oidc_begin`/`oidc_par` signatures are unchanged; the regenerated model structs
  (see Binary compatibility) gained members, so the ABI version is now 5 -- rebuild.
- Tests: the 13 tests of §37.9, the five `idp_hint` tests and the §9 refresh-reuse confirmation
  (`tests/test_native_signin.cpp`).

- **`oidc_par` pushes the begin URL's hint** (C165-11, D-N36, §26.2 rule 8): when its own `idp_hint` is unset,
  the `axiam_idp_hint` that `request.url` carries is pushed in the body; the argument wins when both are set.
  Tests: `par_idp_hint_from_begin_url_pushed`, `par_idp_hint_argument_wins` (`tests/test_native_signin.cpp`).

- **A `3xx` from an `/oauth2/*` POST is a `NetworkError`** (C165-25, §12.1 rule 3): the shared OAuth2
  response mapping (`raise_grant_error`) and the UMA ticket exchange now read the status before the body, so a
  `3xx` carrying an `error` member is no longer an `OAuthProtocolError`. No redirect was ever followed.
  Tests: `tests/test_oidc_errors.cpp` (3xx on exchange and device authorization).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Binary compatibility

The shared library's ABI version is now 5 (`libaxiam_cpp.so.5`) (C165-03, D-N32): the regenerated model
structs changed size and layout. `FederationConfigResponse` gained `NativeLoginTrustResponse native_login`
after `mints_client_secret`; `CreateFederationConfigRequest`, `UpdateFederationConfigRequest`, the three
OAuth2 client structs, `SecuritySettings` (`std::optional<OAuth2Policy> oauth2`), `SetOrgSettings` and
`TenantSettingsOverride` gained `std::optional` members mid-struct. Rebuild against this release. Aggregate
initialisation by position must name the new members. The `oidc_begin`/`oidc_par` function signatures are
unchanged.

### Changed

- **Server floor** (C165-04, D-N33): federation-config admin calls (`federation.create_config`, `get_config`,
  `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
  `FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older server fails
  to decode.
- Regenerated management members: `default_idp`, `refresh_reuse_response` (preserved by the
  read-modify-write forms, §34.9 (i)), `native_login`, and the `TokenRequest` /
  `PushedAuthorizationRequest` members of openapi 1.2.0.
- Informative, no code change: a replayed refresh token now ends the session server-side by default
  (tenant setting `oauth2.refresh_reuse_response = revoke_session`); `invalid_grant` on `oidc_refresh`
  means the session is over and is never retried (§9).

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- Build the stub JWT header from its JSON in raw_nonce_sent_not_hash

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Fixed

- **Crash or hang of concurrent requests on libcurl 8.11.0 - 8.15.x** (#83). From 8.11.0,
  libcurl builds the `Cookie:` request header from a list that links the shared jar's own cookie
  objects through a node embedded in each cookie, and walks that list after releasing the share's
  cookie lock, so two pooled handles sending the session cookie at once corrupt each other's list:
  a `SIGSEGV` in `http_cookies()` or a thread spinning forever in `Curl_llist_destroy()`. Fixed
  upstream in 8.16.0 ("http: do the cookie list access under lock"); Debian trixie ships 8.14.1,
  which is how the g++-16 CI leg found it. `CurlTransport` now holds the cookie lock (a recursive
  mutex) across that window itself, from `CURLOPT_PREREQFUNCTION` until the request header has gone
  out, only when the runtime libcurl is in the affected range. Reproduced in the `gcc:16` image
  (5 failures in about 180 runs of the libcurl tests, 4 in parallel; 0 in 600 with the fix).
- **`CURLOPT_NOSIGNAL` is set on every handle** (#83 audit). Without it each transfer, on every
  thread, saved and restored the process-wide `SIGPIPE` disposition, racing with the others and
  with the application; libcurl avoids `SIGPIPE` itself with `MSG_NOSIGNAL` / `SO_NOSIGPIPE`.
- Tests: the runner prints and flushes `[ .. ] <case>` before each case, so a crash or a timeout
  names the case that was running instead of stopping at a 4 KiB stdout boundary;
  `AXIAM_TEST_FILTER=a|b` runs only matching cases. The loopback servers of
  `test_integration_curl.cpp` and `test_transport_concurrency.cpp` join their threads on
  destruction (a failed assertion was a `std::terminate`), and every test server sends with
  `MSG_NOSIGNAL`. CI: the g++-16 leg runs the suite five times under gdb
  (`scripts/run-tests-under-gdb.sh`), which prints every thread's backtrace on a crash or on a
  hang interrupted at 300 s, and still fails on an ordinary test failure.

- Guard libcurl 8.11-8.15 shared-cookie-jar race; gdb diagnostics in CI

- Contract 1.65 review sweep 2 (C165-25)

- Contract 1.65 review findings (C165-03, C165-04, C165-11)

## [1.1.3] - 2026-10-29

### Changed

- **Vendored nlohmann/json 3.11.3 -> 3.12.0** (`third_party/nlohmann/json.hpp`, the upstream
  release asset byte for byte under the existing vendoring banner). Upstream calls the release
  backward-compatible; the header is a private implementation detail of the library, so no public
  type changes and the ABI (`SOVERSION` 4) is unaffected. `conanfile.py` raises its
  `nlohmann_json` requirement floor to `[>=3.12.0]` to match.
- **CI compilers are pinned rather than taken from `ubuntu-latest`**, whose label moves from
  Ubuntu 24.04 to 26.04 between 2026-10-19 and 2026-11-19. The C++17 floor legs are g++ 14 (the
  oldest maintained GCC branch; GCC 13 closed with 13.5 in September 2026) and clang++ 18 (the
  Ubuntu 24.04 LTS default); the C++23 legs are the newest GA compilers, g++ 16 and clang++ 23.
  Previously the four legs were g++ 13 and clang++ 18 at both standards. The supported C++
  standards are unchanged: C++17 floor, C++23 newest.

- Run the g++-16 leg in the official gcc:16 image

- Pin the compiler matrix and cover the newest GA compilers

- Vendor nlohmann/json 3.12.0

## [1.1.2] - 2026-10-23

Contract 1.64 (§34.8) and the 1.63 conformance follow-ups (#78). `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored byte for byte from ilpanich/axiam `356a6da` (platform
PR #793 merge; this SDK vendors no `proto/`; `opaque-test-vectors.json` is unchanged);
`scripts/gen_management.py --check` is current, with no new operation (**202 across 29**). The README states
conformance at contract 1.64. **Version: patch (1.1.2), in lockstep with the AXIAM 1.1.2 platform release
(§34.8: "releases under the patch-bump rule").** No symbol is removed and no signature changes
incompatibly; two public types gain members, covered by the ABI bump (`SOVERSION` 3 -> 4), and one test-only
member function is added (`Client::_set_clock_test_seam`; no layout change). The behaviour changes are recorded
under *Changed* (`plan`'s refusal, a correction of a refusal released a week ago to what §27.6.2 item 4 and
§34.2 P12.2 already say; and the device poll's status handling, which the amended §14.2 rules 6 and 9 require)
and under *Fixed* (a transport failure on the poll is now retried inside the attempt, and a retry inside a
poll never waits past the grant's deadline); none changes a signature, so none takes the minor.

### Fixed

- **A `429 rate_limit_exceeded` on a device poll is waited out** (contract 1.64 (b), §14.2 rule 9).
  `device_login` waits `Retry-After` (a minimum, replacing that round's interval wait, capped at the
  `expires_in` deadline: past it the loop raises `expired_token` and sends nothing), does not raise the
  interval and polls again. A `429` on the poll is no longer retried inside the poll, so the loop
  owns the wait; the single `device_poll` still raises the `OAuthProtocolError`, now carrying the
  response's `Retry-After` on `retry_after()`. Tests (§14.6): `tests/test_oidc_grants.cpp`. The 1.63 §14.6
  tests are unchanged.
- **A transport failure on the device poll is retried inside the attempt** (C164-39, §16.2, §14.2 rule 6). The
  poll's §16 loop sent through `send_raw`, which throws on a transport failure, so a connection reset ended the
  attempt at once and `device_login` waited a full interval per failure; it now retries up to the §16.1 cap of
  three requests, then raises the `NetworkError`. `introspect` had the same shape and gets the same fix.
- **A retry inside a poll never waits past the grant's deadline** (C164-36, §14.2 rule 4, §34.2 P10). Under
  `device_login` and `ciba_await` the §16 wait (`Retry-After` a floor of up to an hour) was not capped at
  `expires_in`, so a `503` + `Retry-After: 120` against a 30 s grant sent requests after the deadline. Now,
  when the wait would reach the deadline, nothing more is sent and the typed `expired_token` is raised at
  once; a bare `device_poll` / `ciba_poll` keeps the §16 behaviour. Tests: `tests/test_oidc_grants.cpp`,
  `tests/test_ciba.cpp` (on a virtual clock; both fail against the previous code).
- **A device grant no longer ends up to a second early** (C164-48). The deadline is kept in milliseconds on a
  monotonic clock, not whole seconds, so a last-second retry that lands inside the grant is served and one that
  lands on it is refused.
- **A sleep that overshoots cannot carry a request past the deadline** (C164-54, §14.2 rule 4, §33.7 rule 4,
  §34.2 P10). Every deadline check ran before the sleep, so an OS oversleep could send a request a few
  milliseconds late; the clock is now read again after each sleep (the interval waits and the §16 waits inside a
  poll, device and CIBA) and the typed `expired_token` is raised without sending. A hostile `expires_in` is
  clamped to [0, about 31 years] (C164-58) so converting it to milliseconds or nanoseconds cannot overflow in
  either direction: a hugely negative value used to wrap into a far-future deadline and the poll was served; a
  value <= 0 now expires at once, as a zero always did.
- **The cookie-less handle pool is bounded by `max_concurrent_requests`** (C163-20). Before this a burst of
  `/oauth2/*` calls opened an unbounded number of connections; now `n + 1` concurrent calls against a cap
  of `n` hold `n` handles. Test: `tests/test_transport_concurrency.cpp`.

### Binary compatibility

The shared library's ABI version is now 4 (`libaxiam_cpp.so.4`): `OAuthProtocolError` (`retry_after`,
`http_status`) and `NetworkReplyProfile` (`termination_action_wire`, `service_type_wire`) gained members at the
end; not source-breaking. Rebuild against 1.1.2.

### Changed

- **On the device poll, the status decides** (contract 1.64 as amended; C164-03, C164-04, §14.2 rules 6 and 9).
  A `5xx` is a `NetworkError` whatever its body, so AXIAM's `500 {"error":"server_error"}` mid-poll is retried
  under §16 and then waited out by the loop instead of ending the grant with an `OAuthProtocolError`
  (`device_login` and a single `device_poll` alike). Any `429` is the rule-9 wait whatever its body names, so a
  `429 {"error":"slow_down"}` (a server before 1.1.2, or an intermediary) no longer raises the interval, and a
  bodiless `429` honours `Retry-After` as a floor; a single `device_poll` on a `429` is now always an
  `OAuthProtocolError` with `error() == "rate_limit_exceeded"` (a bodiless one was a `NetworkError`), so
  **a caller driving its own loop that caught only `NetworkError` for a `429` must also catch
  `OAuthProtocolError`**; and, in the reverse direction, **a hand-rolled loop that caught `OAuthProtocolError`
  with `error() == "server_error"` from `device_poll` now receives a `NetworkError`**, which is not terminal.
  `OAuthProtocolError::http_status()` is new. Tests: `tests/test_oidc_grants.cpp`.
- **`plan`'s refusal of an unknown carried open-enum value is a `std::invalid_argument`** (C163-07), no longer
  `management::ValidationError`: it is a local refusal of a value the SDK cannot send (§27.6.2 item 4, P12.2),
  not the server's `400`/`422`. **Code that caught `ValidationError` (or `NetworkError`) around
  `ManifestApi::plan`/`apply` for this case must catch `std::invalid_argument`.** Nothing is written, as
  before.
- **The refusal quotes the value** (C163-10, D-15): `NetworkReplyProfile` gains
  `std::optional<std::string> termination_action_wire` and `service_type_wire`, the wire text as the server
  sent it (informational, never sent), and the message names the member and the value, capped at 64 bytes with
  control and non-ASCII bytes shown as `?` (C164-21).

### Added

- `Client::_set_clock_test_seam(std::function<std::int64_t()>)`, a test-only seam for the clock (milliseconds)
  the device grant's deadline reads (as `_set_retry_test_seams` is for the §16 sleeper); nothing in `src/` calls it.
- `OAuthProtocolError::retry_after()` (`std::optional<std::chrono::milliseconds>`), the response's
  `Retry-After` when it carried a parseable one.

### Tests

- C164-48: the CIBA and device deadline boundaries are pinned (`>=` vs `>` mutants fail), and
  `CibaAwaitOptions::clock` documents that it governs the interval waits and the deadline while the §16 wait
  inside a poll sleeps on the client's own sleeper. C164-54: four oversleep tests (an OS sleep that overshoots
  the interval wait, or the §16 wait inside a poll, for the device grant and for CIBA); removing any one of the
  four re-checks fails its test. C164-58: one test per re-check where the sleep ends exactly on the deadline
  (`>=` to `>` on any of the four fails), and hostile `expires_in` tests for the device grant and CIBA (run under
  UBSan in the sanitizer leg; removing the lower clamp fails them).
- C164-38: the W7.1c in-poll retry test now covers a transport failure (twice then `200`: three requests;
  three failures: three requests and the `NetworkError`; retry off: one) and `device_login` taking its next
  interval after the cap is exhausted (4 calls). C164-41: `README.md` no longer says "the one behaviour note".

- C163-09: `tests/test_manifest_network.cpp` covers the `service_type` refusal, the stated case's
  `replace_profile` body (`radius_request`, never the unknown value) and `Unchanged` with no write (`apply`,
  both members; C164-12).
- C163-08: the mock server also sets `axiam_csrf`; the control after the `/oauth2/*` calls is a state-changing
  `POST` asserting `Cookie` (`axiam_session`, `axiam_csrf`) and `X-CSRF-Token`
  (`tests/test_integration_curl.cpp`).

## [1.1.1] - 2026-10-21

Contract 1.63 (§34.7) and the two follow-ups of the 1.62 conformance review (#76). `CONTRACT.md`,
`openapi.json` and `management-registry.json` are re-vendored byte for byte from ilpanich/axiam
`d919ba0cc` (branch `claude/release-1.1.1`; this SDK vendors no `proto/`; `opaque-test-vectors.json`
is unchanged); `scripts/gen_management.py --check` is current, with no new operation (**202 across 29**).
The README states conformance at contract 1.63. Cut as 1.1.1 in lockstep with the AXIAM 1.1.1 platform
release; a public value type gains a member (below), covered by the ABI bump, and nothing is removed.

### Fixed

- **No session cookie and no `X-CSRF-Token` on any `/oauth2/*` request** (contract 1.63 (a), §6.1
  rule 11, §12.1 rule 3). The token endpoint (exchange, refresh, device poll, CIBA poll), `introspect`,
  `revoke`, `device_authorize`, `par`, `ciba_initiate`, the UMA ticket exchange, the JWKS fetch and the revocation feed are now
  `sessionless`: they neither read nor write the cookie jar. Before this, a client that held a login
  session replayed its `axiam_*` cookie to them. Test: `tests/test_integration_curl.cpp` (real libcurl
  transport and a jar holding a session: a device authorization, a poll and a token request, none carrying
  the cookie or the header). The cookie-less requests ride a small pool of cookie-less handles, so they keep a
  hot connection of their own, and `CurlTransport` treats any request under `/oauth2/` as sessionless whether or not the call site flagged it; `tests/test_transport_reuse.cpp` no longer routes its verb check through the JWKS.
- **`plan` refuses an unknown open-enum value on an unstated member** (C162-07, §27.6.2 item 4 as amended
  in 1.62). A network profile `Update` used to carry a `termination_action` or `service_type` it read as
  `Unknown` into the `PUT`, where it failed at serialization; `plan` now raises `ValidationError` naming the
  member, after the reads and before any write, unless the manifest states that member. Tests:
  `tests/test_manifest_network.cpp` (a profile read with `termination_action: "future"`, another member
  stated, the refusal and no `PUT`; and the stated member proceeding). The open enum keeps no raw text, so the
  message names the member, not the value.

### Added

- **`PageRequest::site`** (C162-16, §36.8 test 4). `next()` carries it, so a walk over `list_segments` keeps its
  `site` filter; the call's `site` argument still wins and is recorded in `Page::request`. Test:
  `tests/test_manifest_network.cpp`.

### Binary compatibility

- **The shared library's ABI version is now 3 (`libaxiam_cpp.so.3`).** `PageRequest`, which `Page<T>` embeds
  and the library fills, gained a member at the end. It is not source-breaking: designated and positional
  aggregate initialisers that already compiled still do. Rebuild against 1.1.1.

### Notes

- `DeviceAuthorizationRequest.client_id` (now nullable in the spec) is not modelled by this SDK, which builds
  that form itself; nothing changes. No DPoP proofs are generated, so §21.7.4's key lifetime has nothing to
  bind here. C++ ships no AMQP, so 1.63 (c) does not apply. `axiam::kVersion` is "1.1.1", pinned to `CMakeLists.txt` by `tests/test_version_policy.cpp`.

## [1.1.0] - 2026-10-16

Contract 1.62 (§34.6) on top of contract 1.61 (§34.5, the 1.0.1 fields). Release 1.0.1 was
never tagged, so its entries are part of this one section, and **this is the release every
1.61 and 1.62 change ships in** (§34.6 (j)). It is a minor release: a contract record may add
a member or widen a type with a minor bump, and a removal waits for 2.0.0. On the wire it is
additive for a caller that ignores the new members; one request now differs from 1.0.0's (the
device grant's client authentication, below). `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored from ilpanich/axiam `e8722b668` (branch
`claude/release-1.1.0`; this SDK vendors no `proto/`) and the §27 surface regenerated with
`scripts/gen_management.py`: **202 operations across 29 namespaces** (was 190 across 28). The
README states conformance at contract 1.62.

### Source-breaking changes

Neither is a change on the wire; each is a compile-time or build-warning difference.

- **`ManifestKind` has three more enumerators** (`NetworkPolicy`, `NetworkSegment`,
  `NetworkProfile`; §27.6.2). A `switch` over `ManifestKind` with no `default:` now warns
  (`-Wswitch`), which a build with `-Werror` turns into an error. *Migration:* add the cases
  (or a `default:`). `ManifestEntity`, `PlannedChange` and `ApplyReport` gained members at the
  end, so designated and positional aggregate initialisers that already compiled still do.
- **No request member loses a type in this SDK.** §34.6 (i) makes the request `user_id` an
  untyped string in every SDK; here it already was (`std::optional<std::string>` on
  `CreateCertificateRequest` and `SignCertificateCsrRequest`, sent as given and never checked
  as a UUID), so nothing changes. Likewise (f) and (g) already held (below).

### Binary compatibility

- **The shared library's ABI version is now 2 (`libaxiam_cpp.so.2`).** Value types the library
  returns or fills grew in this release: `ApplyReport`, `PlannedChange` and `ManifestEntity`
  gained members (and `ManifestKind` three enumerators), `ConflictError` gained `reason_code_`,
  and the 1.61 and 1.62 members were added to the generated models (for example
  `SsfStream`, `SsfStreamInput`, `ScimTargetInput` and the `network` types). A binary built
  against 1.0.x keeps resolving `libaxiam_cpp.so.1` and must be **rebuilt** to use 1.1.0; the
  loader refuses the mismatch instead of running it. `SOVERSION` (the ABI version, bumped
  whenever a public type's size or layout changes) is now set apart from the package version,
  which stays `1.1.0`: the file is `libaxiam_cpp.so.1.1.0` with SONAME `libaxiam_cpp.so.2`.
  Static builds are unaffected. `tests/CMakeLists.txt` gains `abi_soname`, which reads the
  built library's SONAME with `readelf` and fails unless it is `libaxiam_cpp.so.2`.

### Added

- **The `network` namespace (§36, contract 1.62): twelve operations.** `client.network()` (and
  `client.management().network()`): `list_segments(page, site)`, `create_segment`,
  `get_segment`, `replace_segment`, `delete_segment(id, version)`, `list_profiles(page)`,
  `create_profile`, `get_profile(segment_id)`, `replace_profile`, `delete_profile(segment_id,
  version)`, `get_policy()` and `replace_policy`. Every write is conditional on the `version`
  you read and is never retried; `delete_*` take the `version` as a required `std::int64_t`
  and cannot be called without one. The three `Replace*` bodies
  (`ReplaceNetworkSegmentRequest`, `ReplaceNetworkReplyProfileRequest`,
  `ReplaceNetworkPolicyRequest`) have no public default constructor, so none can be built
  without its required members (§36.8 test 3). `NetworkSegmentKind`, `RadiusServiceType` and
  `RadiusTerminationAction` are open enums. The decision route (`POST
  /api/v1/network/decide`) is not SDK work and has no method (§27.0, §36.11); the registry
  excludes it and the generator check keeps it out.
- **`ConflictError::reason_code()` (§36.4).** The `409` body's `reason_code` as a string —
  `stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`, or a value this SDK has never
  seen, verbatim — and `std::nullopt` when the server named none. Branch on it, never on
  `what()`, which now also carries the server's `message`.
- **`network` in a manifest (§27.6.2, items (n), (u), (v), (w)).** `ManifestKind::NetworkPolicy`,
  `NetworkSegment` and `NetworkProfile`, specified with `ManifestNetworkPolicy`,
  `ManifestNetworkSegment` and `ManifestNetworkProfile` (and `AXIAM_NETWORK_POLICY` /
  `_SEGMENT` / `_PROFILE`). A segment is keyed by site + kind + name, **`kind` being the wire
  spelling** (`access` or `quarantine`; there is no `zones`), a profile by its segment, the
  policy a singleton; the order is policy, segments, profiles. A duplicate natural key, a
  second profile for a segment, a second policy, a dangling `segment` and a segment listing one
  Filter-Id twice are refused with `ManifestError` before any request. `filter_ids` is compared
  as a **set** and written in the order stated. Every member is judged on the value **as
  read** — a profile is the effective, clamped one, so a stated `session_timeout_secs` above
  the cap is an `Update` that `apply` sends and the server refuses (`403`), which is reported
  as the action's failure and stops the `apply`. An `Update` is the full replacement body built
  from the read (every unstated member carried, a member stated with `stated_none<T>()` left
  out), the `version` is the one `plan` read, and a profile's `segment_version` is the response
  of the segment write earlier in the same `apply` when there was one. `ApplyReport` gained
  `failed_reason_code`; a `409` stops the `apply` after one request. `plan` reads with `GET`s
  only (`get_policy`, `list_segments`, `list_profiles`, each to exhaustion). This SDK's
  manifest has no pruning for any kind, so there is no `network` pruning either.
- **`SsfStream::to_input(const SsfStreamChanges&)` — the change-taking form (§32.2, item (e)).**
  Sends the `events_requested` and the `expected_updated_at` **as read** (the server's own
  string; `{}` stays `[]`) and cuts `events_requested` to the new `events_allowed` when the
  changes lower it; an `events_requested` named in the changes is sent as given. An assigned
  `null` for `expected_updated_at` (`std::optional<std::string>{}`) is "none": the key is
  omitted. The plain `to_input()` remains and its documentation now names the caller's duty.
- **`user_id` on `Certificate` and `GeneratedCertificate`** (`std::optional<std::string>`):
  a UUID, `null` and an absent member (a server before 1.0.1) decode, the last two as
  `std::nullopt`, "no account named" — never coalesced or synthesised. Contract 1.61,
  §27.11 rule 5.
- **`user_id` on `CreateCertificateRequest` and `SignCertificateCsrRequest`**, sent exactly as
  set and omitted (never `null`) when unset. Contract 1.61, §27.11 rule 5.
- **`expected_updated_at` on `SsfStreamInput`** (update only; sent as the string given,
  omitted when unset). Contract 1.61, §32.2.

### Changed

- **The device grant authenticates its client (§14.1 rule 2, item (m); the 1.1.0 server
  requires it of a confidential client).** `device_authorize()` and every `device_poll()` of
  a client built with `oidc_client_secret()` now send it as `client_secret` in the form body —
  as at its other token requests, and never as `Authorization: Basic`, whichever of
  `client_secret_post` and `client_secret_basic` the client is registered for (§12.1 rule 3
  stands; item (t)). A public client sends `client_id` and no credential at either endpoint
  and is not refused for having none. `device_poll()` sends `client_id` on every poll. 1.0.0
  and 1.0.1 sent no secret at `device_authorize()`; that was the 1.60 rule, which 1.62
  replaces. A `401 invalid_client` is an `OAuthProtocolError`, sent once and never retried. This
  SDK implements no `private_key_jwt` assertion and no DPoP proof, so a client bound to DPoP
  cannot be driven by it (the server answers `401 invalid_client`); an mTLS client presents its
  certificate on the connection at both endpoints, and `token_type` is read as the response
  says.
- **`update_stream` documents the three meanings of `events_requested` (§32.2, item (h))** at
  the call: absent resets the stream to every event of `events_allowed`, `{}` is the receiver's
  "none", a list is stored as given and refused `400` outside `events_allowed`; and every other
  omitted optional member takes its default.
- **A management `409` carries the server's `message` in `what()`** next to `reason_code()`.
- **`SsfStream::to_input()` also sets `expected_updated_at` to the read's `updated_at`,
  verbatim, and keeps the `events_requested` it read (`{}` as `[]`, never omitted)**, so an
  edit built from a read can neither silently overwrite a write that landed since (a `409`,
  not retried) nor widen what the receiver narrowed. Contract 1.61, §32.2, §32.3 rule 4,
  §32.8 test 1.
- **`CibaPendingList.total_pending` and `truncated` (§33.3 rule 16) are not modelled**: this
  SDK generates the models a registry operation reaches, and none returns the console's
  pending-request list. Contract 1.62 item (d) confirms that "not modelled" is conformant.

### Already held (contract 1.62 items checked, no change needed)

- **(f) An assigned `null` is "none".** `std::optional` has no `null` to send: assigning
  `std::nullopt` to `user_id` (on `CreateCertificateRequest` and `SignCertificateCsrRequest`)
  or `expected_updated_at` (on `SsfStreamInput` and `ScimTargetInput`) omits the key.
- **(g) `expected_updated_at` is the response's own string.** `SsfStream::updated_at` is a
  `std::string`, and both `to_input()` forms send it byte for byte.
- **(i) The request `user_id` is an untyped string**, as above.

### Contract 1.62 corrections (fix pass)

- Re-vendored `CONTRACT.md`, `openapi.json` (version 1.1.0, digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`) and
  `management-registry.json` byte for byte from ilpanich/axiam `e8722b668`; the generator's
  `--check` stays clean. Ships the shared library's ABI version 2 (C162-02, above).

### Tests

- `abi_soname` (CMake test, a shared build on Linux): the library's SONAME is `libaxiam_cpp.so.2`.
- `test_network.cpp` (§36.8's five tests, and the decision route's absence),
  `test_manifest_network.cpp` (§27.9 "Manifest, `network`", and the §27.6.2 refusals),
  `test_contract_162.cpp` (§32.8 test 7, the call-site text, and items (f), (g), (i)), the
  device-grant cases of §14.6 in `test_oidc_grants.cpp` and `test_mtls_endpoint_aliases.cpp`,
  and the generated §27 suites for the twelve new operations.
- `test_contract_161.cpp` (§27.11 rule 5's required test) and three cases in
  `test_ssf_management.cpp` (§32.8 test 1's contract 1.61 assertions, the `409` that is not
  retried, and `to_input()`).

## [1.0.0] - 2026-10-10

The AXIAM C++ SDK at 1.0.0 is a C++17 client (tested through C++23, with g++ and clang++)
for the AXIAM **REST** surface over libcurl, with strict TLS and §6.1 mTLS client
certificates, plus the §22 reactor protocol core over a transport you supply. It conforms
to `CONTRACT.md` §1–§7, §9–§13, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27,
§28, §28.12, §29, §30, §31, §32, §33 and §34 at **contract 1.60** (re-vendored with
`openapi.json` and `management-registry.json` from axiam `8df0e11`), with the MUST-level §16
retry policy and §18 deterministic shutdown, and §32.7 and §33.2 signed (PS256, ES256,
EdDSA). The management surface is 190 operations across 28 namespaces. gRPC (including
§1.1, §1.1.1 and §10.3) and the §8 AMQP consumer are not shipped. This release closes the
contract 1.59 follow-up F-59-11 (ilpanich/axiam#586) and every contract 1.60 row assigned to
C++. From 1.0.0 the SDK is stable and follows semantic versioning.

### Breaking changes

Since `v1.0.0-beta17`. Each is a compile error or a different exception type, never a
silent change on the wire.

- **A local refusal is `std::invalid_argument` (contract 1.60 B5, §34.2 P12.2 (a)).** A
  request carrying an open enum's `Unknown`, an unknown `ScimTargetAuth` /
  `ScimTargetScope` variant, or a `SubjectAltName` that sets neither or both of `dns` and
  `ip` is refused before any request with `std::invalid_argument`, C++'s validation error.
  The `SubjectAltName` refusal used to be a `NetworkError` with
  `cause() == "sdk_programming_error"`, and an `Unknown` used to be sent as `""`.
  *Migration:* catch `std::invalid_argument` around a read-modify-write, and replace an
  `Unknown` value before writing a read back.
- **`UpdateFederationConfigRequest`'s ten nullable members are tri-state (§27.15 note 8).**
  `metadata_url`, `idp_signing_cert_pem`, `idp_metadata_signing_cert_pem`, `provider_slug`,
  `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `apple_team_id`,
  `apple_key_id` and `button_icon` are `std::optional<std::optional<std::string>>`:
  `std::nullopt` omits the member and leaves the stored value, an engaged `std::nullopt`
  sends `null` and clears it, and a value is sent as given. *Migration:* assign
  `std::optional<std::string>("…")` (or `.emplace("…")`) where you assigned a string; use
  `.emplace(std::nullopt)` to clear.
- **`TelemetryEvent` has a sixth alternative, `SsfUnjudgedEvent` (§19.1).** *Migration:* a
  `std::visit` with an exhaustive overload set needs a case for it; `std::get_if` /
  `std::holds_alternative` dispatch is unaffected.

### Added

- **RFC 7592 client configuration (§28.12).** `Client::read_client_registration`,
  `update_client_registration`, `delete_client_registration` and `ClientRegistration`
  (tolerant decoding with `extra_json`; the token and secret are `Sensitive`). The URI must
  be at the client's origin (`std::invalid_argument` otherwise, before any request); the
  requests carry only the registration bearer, on a `sessionless` `HttpRequest` (no cookie
  read or adopted); writes are never retried; an `error` body is an `OAuthProtocolError` at
  any status. `redirect_uris`, `grant_types` and `response_types` are
  `std::optional<std::vector<std::string>>`, so an update sends no list the read lacked,
  and a list of an unexpected shape is kept whole in `extra_json` and sent back as read
  (§34.2 P12.4).
- **Four management namespaces: `saml` (§29), `directory` (§30), `scim_targets` (§31) and
  `ssf` (§32)**, as `client.saml()`, `client.directory()`, `client.scim_targets()` and
  `client.ssf()` (and under `management()`), with the contract's call-site warnings in the
  Doxygen of each operation — `scim_targets.create` and `update` state the credential–URL
  binding (§31.3 rule 2) — and the `sp_signing_cert_pem` RSA/ECDSA rule on the field
  (§29.3 rule 2). `UpdateDirectoryConfig::group_base_dn` / `group_filter` and
  `SamlIdpInfo::active_credential_id` / `next_credential_id` are tri-state. The
  read-modify-write helpers `DirectoryConfig::to_input()`,
  `SamlServiceProvider::to_input()`, `ScimTargetResponse::to_input()` and
  `SsfStream::to_input()` leave the secret absent; `ParseSamlSpMetadata::from_url()` /
  `from_xml()` make exactly one source; `ScimTargetAuth::bearer()` /
  `oauth2_client_credentials()` and `ScimTargetScope::all_users()` / `groups()` build the
  unions, whose unknown `type` decodes and is refused locally if sent. The four replacement
  inputs — `SamlServiceProviderInput`, `SetDirectoryConfig`, `ScimTargetInput` and
  `SsfStreamInput` — have a constructor taking every required member in the spec's order
  and no public default constructor, so none can be built without them. SSF event types
  are strings (`SsfEventType` is `std::string`, the six URIs as
  `management::ssf_event_type::k…`, `is_known_ssf_event_type()` informational): an event
  type this SDK has never seen decodes as itself and is sent back unchanged by
  `update_stream`, and the server judges it (contract 1.60 B4).
- **`expected_updated_at` on `ScimTargetInput` (§31.3 rule 4, contract 1.60).** Passed
  through unchanged on `update`; when the target was written since, the server answers
  `409` (`ConflictError`) and writes nothing. `ScimTargetResponse::to_input()` fills it
  with the read's `updated_at`.
- **`window_minutes` on notification rules (§27.15 note 1).** Optional on
  `CreateNotificationRuleRequest` and `UpdateNotificationRuleRequest`, always on
  `NotificationRuleResponse`; sent as given and never clamped (the server answers `400` for
  a value outside 1 – 1440), omitted when unset.
- **`allow_sha1_signatures` and `idp_metadata_signing_cert_pem` on the federation
  configuration (§27.15 notes 6 and 7).** Optional on `CreateFederationConfigRequest` and
  `UpdateFederationConfigRequest`, sent only when set; `FederationConfigResponse` carries
  both, and a response without `allow_sha1_signatures` (a server before 1.0.0) reads
  `false`.
- **SSF receiver helper (§32.7).** `axiam::ssf::SsfReceiver` (`<axiam/ssf.hpp>`):
  `verify_set` runs the nine steps and refuses with `SetVerificationError` and a
  `SetFailureReason` (`push_error_code()`, `SetErr::from_reason`); `poll` sends only the
  members you set, acknowledges nothing itself and is retried per §16 on transport, `408`,
  `429` and `5xx` only. The `ReplayStore` is pluggable (`MemoryReplayStore` by default,
  bounded by the window and unbounded in count), the replay window has a seven-day floor,
  and `event_types` names the URIs. A SET that `poll` could not judge — its key fetch or
  the replay store failed — is listed in `SsfPollResult::unjudged`, in neither `events` nor
  `refused`, with its `jti` unrecorded, and the rest of the batch is returned (§34.2 P1,
  the second form). `SsfReceiver::_set_clock_for_testing()` is a test seam for the fetch
  limit and the key-cache lifetime.
- **`SsfUnjudgedEvent` (§19.1, contract 1.60).** A `poll` that returns leaving SETs
  unjudged emits it: `ssf.poll`, the count and the category (`key_fetch` or
  `replay_store`), one event per category, never a `jti` or a SET.
- **CIBA (§33).** `Client::ciba_initiate` (never retried), `ciba_poll`, `ciba_await` (with
  an injectable `CibaClock`; the deadline is anchored at the response-received instant),
  `ciba_handle_ping` (constant-time bearer check), the signed request form through
  `CibaRequestSigner::from_pem` for PS256, ES256 and EdDSA, and
  `OAuthProtocolError::is_access_denied()` / `is_expired_token()`.
- **Discovery members.** `MtlsEndpointAliases::backchannel_authentication_endpoint`
  (§21.3.1's seventh alias) and the four CIBA members on `OidcConfiguration`; and, from
  contract 1.60 (§21.5), `revocation_endpoint_auth_methods_supported`,
  `revocation_endpoint_auth_signing_alg_values_supported`,
  `introspection_endpoint_auth_methods_supported` and
  `introspection_endpoint_auth_signing_alg_values_supported`, each optional (empty means
  absent) and informational: how the SDK authenticates is unchanged.
- **`Sensitive<T>::expose()`**, the public accessor §7 rule 3 names; the README and
  examples use it, and the §28.12 example persists the rotated
  `registration_access_token` with it.
- **`HttpRequest::replayable`** for custom `Transport` implementations: `true` only on a
  request the SDK itself may send again (see Fixed).

- The four revocation and introspection discovery members; a refresh's scope is the response's (contract 1.60 §21.5, §12.1)

- Federation update nulls clear; allow_sha1_signatures absent reads false; to_input() sends expected_updated_at (contract 1.60 §27.15, §31)

- A local refusal is std::invalid_argument; an unseen event-type URI round-trips (contract 1.60 B5, B4, P12.2)

- The four replacement inputs cannot be built without their required members (R-27, F-4)

- expose() is the single public accessor; docs persist the rotated token with it (R-19, F-8)

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management and the receiver helper (CONTRACT §32, §32.7)

- scim_targets namespace semantics and required tests (CONTRACT §31)

- Saml namespace semantics and required tests (CONTRACT §29)

- Directory namespace semantics and generator infra (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **Management reads follow §16 (§27.4 rule 8).** A `GET` is retried on `408` and `429`
  as well as on transport failures and `5xx`, and honours `Retry-After`.
- **A management `400` / `422` `ValidationError` carries the server's `message`.**
- **A refresh's `scope` is the response's (§12.1, contract 1.60).** `oidc_refresh` already
  took it from the response, never from the request or the original grant; it is now
  pinned by a test, since a server narrows a grant whose client registration was narrowed.
- **The `actor_token` of a token exchange is this client's own (§15.2 rule 9).**
  `TokenExchangeParams::actor_token`, the README and `examples/token_exchange.cpp` obtain
  it from the same client's `client_credentials` grant; a token issued to another client
  is answered `400 invalid_request` and surfaces unchanged.
- **Documentation.** The README states conformance at contract 1.60, the P11 connection
  rule, the replay-store and `replayed` acknowledgement rules (§34.2 P2, P4) and the
  tri-state federation update. The §27 surface is regenerated from contract 1.60's
  `openapi.json` and `management-registry.json` by `scripts/gen_management.py`, which now
  carries the contract's call-site and field notes, the tri-state members and the local
  prechecks as tables, and the drift check gates the release.

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog; the vcpkg port at the declared version

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- The actor token is the exchanging client's own client_credentials token (contract 1.60 §15.2 rule 9)

- re-vendor CONTRACT.md at contract 1.60

- Contract 1.59 conformance statement and changelog (F-59-11)

- §31.3 rule 2 on scim_targets.create, the ECDSA note on sp_signing_cert_pem (R-29, F-6, F-7)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- **A never-retried write arrives exactly once (contract 1.60 A6, §34.2 P11).**
  `CurlTransport` sets `CURLOPT_FRESH_CONNECT` and `CURLOPT_FORBID_REUSE` on every request
  that is not a `GET` and that the SDK does not itself repeat, so libcurl has no dead pooled
  connection to re-send a dropped write over; a `GET` after a write still reuses the pool.
- **`ciba_poll` retries a `5xx` whatever its body (§33.4, §33.7 rule 5, P8).** A
  `500 {"error":"server_error"}` no longer ends `ciba_await`: it is §16-retried, a
  `NetworkError` once §16 is spent, and never terminal in the await loop.
- **SSF JWKS fetches are rate-limited when they fail (§32.7 step 4, P6).** The
  once-a-minute limit counts every failed fetch, the cold-cache fill and an expired cache's
  refresh included; a SET needing a held-off fetch raises `NetworkError` without a request.
  A successful fill is not "the refetch", so an unknown `kid` right after it still gets its
  one refetch.
- **After a replay store fails, a `poll` batch asks it nothing more (§34.2 P1, contract
  1.60).** Every later SET that passes steps 1 – 8 is unjudged; one that fails them is
  still refused.

- The key cache expires within ten minutes; a failed store ends the batch's store calls; poll emits ssf_unjudged (contract 1.60 P6, P1, §19.1)

- A replay store that cannot answer is raised as NetworkError and is no verdict (contract 1.60 B1, P3, P4)

- A never-retried write goes on a fresh connection and arrives once (contract 1.60 A6, P11)

- Reads are retried on 408 and 429 and honour Retry-After (R-30, F-11)

- Event types are strings; an unknown value is refused locally, never sent as "" (R-22, F-5)

- RFC 7592 update sends only the lists the read carried, mistyped ones as read (R-23, F-10)

- A 5xx on ciba_poll is transient whatever its body (R-11, F-2)

- A failed JWKS fetch, the cold-cache fill included, waits out the minute (R-8, F-13)

- Poll never keeps a jti it does not return; unjudged SETs listed (R-1, F-1)

### Security

- **The SSF key cache expires (§34.2 P6, contract 1.60).** It used to keep verifying with
  a key the transmitter had removed; it now expires ten minutes after the successful fetch
  that filled it, and the next SET fetches again.
- **A replay store that cannot answer is no verdict (contract 1.60 B1, §34.2 P3, P4).**
  `verify_set` raises whatever the store threw as a `NetworkError`
  (`cause() == "replay_store_unavailable"`, no reason code), so it is never read as
  `replayed`, and `poll` lists the SET as unjudged, unrecorded and unacknowledged.
- **`Sensitive<std::string>` overwrites its bytes** on destruction, reassignment and move.

## [1.0.0-beta17] - 2026-09-25

### Added

- Group role bindings, metadata, service_accounts (CONTRACT §27.6.1)

- Align authenticate_device() with CONTRACT §6.1 rules 6-10

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- **`Client::Builder::with_acting_tenant(std::string)` and, on an existing
  client, `Client::acting_tenant(const std::string&)` /
  `Client::clear_acting_tenant()`** (CONTRACT.md §5.2 rule 1). Sends
  `X-Axiam-Tenant` on every `/api/v1` REST call this client makes — login,
  refresh, logout, `check_access`/`batch_check`, every `management()` call,
  and every self-service/WebAuthn POST alike (§5.2.2 rule 4) — only when
  set, byte-for-byte what every request sent before this. The value must be
  a UUID, checked client-side with zero wire calls on both forms. The
  on-client form is gated on a held login result: refused client-side
  (`AuthzError`, zero wire calls) unless `organization_level` is `true`, and
  refused outside `reachable_tenant_ids` when present (§5.2.3 rule 4); a
  client holding no login result sends the header and lets the server's
  `403` decide. `login`, `login_opaque`, `verify_mfa`, `mfa_setup_confirm`
  and the WebAuthn setup completion reset the gate to exactly what their own
  response reports; the WebAuthn authenticate ceremony,
  `authenticate_device()`, `sso_complete()`, `sso_complete_oauth2()`,
  `sso_complete_handoff()` and `logout()` reset it to UNKNOWN (never to "not
  organization-level"). The §17 decision memo key gained a fifth, optional
  component (the acting tenant), so two tenants asking the same question
  through one session no longer share a cached answer. Scoped to
  `Client::Impl` and shared across every `Client` copy of one `build()`
  call, like every other piece of session state this SDK already shares —
  see the README for why this differs from the Rust reference's per-handle
  scoping.

- **`authenticate_device()` now behaves per CONTRACT.md §6.1 rules 6–10.**
  The return type (`DeviceAuth { access_token, token_type, expires_in }`)
  was already correct. Reachable only on a client built with
  `with_client_cert()` — `AuthError`, client-side, zero wire calls,
  otherwise. On success the token is **adopted** as this client's
  credential (`Authorization: Bearer`, on every request from here on) and
  every request — this one included — withholds any cookie a prior session
  on this client left in the jar. There is no refresh token for this
  credential (D-6 of the dogfooding remediation plan): a later `401` on it
  is `AuthError` with no §9 refresh attempt, even when this client also
  holds a cookie session. A `429` is `NetworkError`, not `AuthError`, and is
  not retried. Resets the §5.2 acting-tenant gate to unknown (no
  `LoginUserInfo`) and clears the §17 decision memo (a credential change).

- **CONTRACT.md §27.6.1 manifest additions**, at this SDK's flat-entity
  tier: `resources[].metadata` (`ManifestEntity::metadata_json`, whole-object
  JSON-value drift); the two-shape role binding on `Group` and the new
  `ServiceAccount` kind (`ManifestRoleBinding` — a bare role key, or
  `{role, resource, inherit}`, reconciled additively, with a full rebind —
  unassign, assign, `tenant_scope` carried across, best-effort restore on a
  failed assign — for a binding whose resource/inherit changed);
  `service_accounts` (`ManifestKind::ServiceAccount`,
  `AXIAM_SERVICE_ACCOUNT(...)`), reconciled by `name` with a client-side
  refusal when a stated name matches more than one existing account, and
  whose `Create` outcome carries the one-time `client_secret`
  (`PlannedChange::service_account_secret`, `Sensitive<T>`) even when a
  later action of the same `apply` fails.

- **`PlannedChange::service_account_secret`** (new field, `std::optional<
  Sensitive<std::string>>`) — see above.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- State acting_tenant()'s in-place form and that logout() does not clear it

- §6.1 rule 7 is a runtime gate here, and say why

- Fix stranded resource_type fixtures, cover remaining §27.6.1 paths

- Use a non-key PEM placeholder in device-cert fixtures

- README conformance at contract 1.51, CHANGELOG

- Re-vendor contract 1.51 and regenerate the §27 surface

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#68) already implement. The README's conformance line
  moves to 1.52.

Contract 1.51 — the dogfooding remediation. Re-vendored `CONTRACT.md`
(sha256 `0ac7fd75f83c…`), `openapi.json` and `management-registry.json` from
`axiam@56fbe44`; this SDK vendors no `proto/`, having no gRPC transport.

### Fixed

- Accept a device credential for the management session check

- Compare reachable_tenant_ids as UUIDs, not case-sensitive strings

- Refuse a SubjectAltName holding neither or both of dns/ip

- Refuse a plain (no-resource) manifest binding that states inherit: false

- Refuse a malformed 200 from the device login, adopt nothing

- Release an adopted device credential when any other call completes a session

- Authenticate_device() sends no request body or Content-Type

- Report the restore's own outcome after a failed manifest rebind

- Decode absent inherit as true on role-side assignment listings

- Accept a stated inherit:true, cover plain-over-scoped and full convergence

- Resource_type is stated or refused, never defaulted to "folder" (dogfooding plan §13 row 17)

- Send a nested resource's parent_id (dogfooding plan §13 row 17)

- TokenAuthenticator::authenticate() enforces §10.1 rule 9 (contract 1.51)

- **A management call now reaches the wire after `authenticate_device()`,
  with no cookie session at all** (CONTRACT.md §27.4 rule 1, CONTRACT 1.52
  N4.7 (C-12) — found in this SDK while addressing the same rule for the
  Python SDK's `c12-findings.md` entry; not itself listed there for C++).
  `Transport::send()`'s rule-1 session check tested only `session` (the
  cookie-session flag), so a client that had called `authenticate_device()`
  and held only a device credential — no cookie session at all — was
  refused every management call client-side with `AuthError`, even though
  `build_request()` already presents that credential as `Authorization:
  Bearer` on exactly this request. The check now accepts either credential,
  the same condition `Client::has_session()` already used.

- **`acting_tenant()`'s `reachable_tenant_ids` check now compares tenant ids
  as UUIDs, not as case-sensitive strings** (CONTRACT.md §5.2.3 rule 4,
  CONTRACT 1.52 N5.6 (C-12)). Before this fix, the reach check was a plain
  `std::find()` over `reachable_tenant_ids`, an exact byte compare — a
  caller passing a tenant id spelled in a different hex case than the
  server's own (lower-case) spelling was refused with `AuthzError` for a
  tenant the principal could genuinely reach. Missed by the existing test
  suite because every `reachable_tenant_ids` fixture used all-digit UUIDs
  (no `a`-`f`), on which a case-sensitive and a case-insensitive compare
  agree. `acting_tenant()` still sends the header exactly as the caller
  spelled it — only the reach *check* is case-insensitive now, not what
  reaches the wire.

- **`SubjectAltName` refuses a value that holds neither or both of `dns`/
  `ip`, client-side, before any request** (CONTRACT.md §27.13, CONTRACT
  1.52 N3 (C-12)). `SubjectAltName` is an externally-tagged union — sent as
  exactly one of `{"dns": …}` / `{"ip": …}` — modelled as two independent
  `std::optional` members. Before this fix, `to_json()` silently emitted
  `{}` for a value with neither engaged (a shape the server's tagged
  decoder has no arm for) and `{"dns": …, "ip": …}` for a value with both.
  `to_json()` now throws `NetworkError` for either, and a malformed element
  inside a `std::vector<SubjectAltName>` (e.g.
  `CreateCertificateRequest.subject_alt_names`) now refuses the WHOLE
  request rather than reaching the wire with a bad element folded in.
  Generated code: `scripts/gen_management.py` emits this check for any
  schema its `externally_tagged()` detector recognises, not only
  `SubjectAltName` by name, and its round-trip test fixtures for such a
  type now build a well-formed one-tag-engaged example instead of `{}`.

- **An engaged-but-empty `subject_alt_names` no longer reaches the wire as
  `"subject_alt_names":[]`** (CONTRACT.md §27.13, CONTRACT 1.52 N3 (C-12)).
  `CreateCertificateRequest.subject_alt_names` /
  `SignCertificateCsrRequest.subject_alt_names` used the ordinary
  `if (value.field)` optional guard, which an ENGAGED optional holding an
  empty vector passes — built from a filtered collection with nothing left
  in it, say. The key is now omitted whenever the vector is empty, engaged
  or not, the same discipline `tenant_scope` already had (§5.2.3 rule 1).

- **The `SubjectAltName` header doc no longer calls it a "SPARSE body."**
  That description says every member may be independently sent or omitted;
  `SubjectAltName` is the one struct here where that is false — exactly one
  member is ever engaged. The generator now gives an externally-tagged
  struct its own doc text instead of the generic sparse-body one.

- **A manifest's plain (no-`resource`) role binding that states
  `inherit: false` is now refused client-side** (CONTRACT.md §27.6.1 item 2,
  CONTRACT 1.52 N6.2 (C-12)). `inherit: false` narrows a binding to one
  resource; a plain binding names none, so the pairing has nothing to mean.
  Before this fix, `{role, resource: std::nullopt, inherit: false}` passed
  `validate()` and reached the wire as `inherit: false` with no `resource`
  at all — a shape `ManifestRoleBinding` can express but the contract never
  defines the meaning of. A stated `inherit: true` with no `resource` is
  unaffected: item 2's first bullet accepts it on any binding, planned
  exactly like an omitted one, matching this SDK's existing behaviour.

- **A malformed `200` from `POST /api/v1/auth/device` is refused, not
  adopted** (CONTRACT.md §6.1 rule 6, CONTRACT 1.52 N4.2 (C-12)). Before this
  fix, an unparseable body, a non-object body, or an object with no (or an
  empty) `access_token` was still adopted: `device_access_token` was
  overwritten with an EMPTY `Sensitive<std::string>`, `device_session` was
  set `true` regardless, and the acting-tenant gate was reset to unknown —
  leaving the client with `has_session() == true` and a credential that
  could never authenticate anything, and clobbering whatever device
  credential a prior successful `authenticate_device()` call had adopted.
  `authenticate_device()` now throws `NetworkError` for a malformed `200`
  and changes no client state at all — the previous credential (if any), the
  cookie jar and the acting-tenant gate are left exactly as they were,
  matching the existing behaviour for a refused (non-2xx) device login.

- **An adopted device credential is now released the instant any other call
  completes a session** (CONTRACT.md §6.1 rule 6, CONTRACT 1.52 N4.4 (C-12)).
  Before this fix, `authenticate_device()`'s `device_access_token` /
  `device_session` were set once and never touched again by anything but
  `close()` — `login()`, `login_opaque()`, `verify_mfa()`,
  `mfa_setup_confirm()`, both WebAuthn finish ceremonies, `sso_complete()`
  and `sso_complete_oauth2()`/`sso_complete_handoff()` all left them in
  place, so `build_request()`'s `!device_access_token.empty()` branch kept
  attaching the STALE device bearer — and withholding the fresh session's
  cookie — to every request made after any of those calls succeeded, making
  the new session unreachable. `logout()` likewise cleared only `session`,
  so `has_session()` (`session || device_session`) stayed `true` and the
  released device bearer kept riding on every request after logout.
  `authenticate_device()` called again (device re-authentication, rule 6) is
  unaffected — it already overwrote both fields with its own new values.

- **The manifest now sends group → role bindings at all.** Before this, a
  `Group`'s `depends_on` only ordered it after the roles it named; nothing
  ever called `roles().assign_to_group()`. Bindings are now reconciled
  additively — a binding the manifest does not name is left untouched,
  whichever subjects hold it.

- **A nested resource's `parent_id` now reaches the wire** (dogfooding plan
  §13 row 17). `ManifestEntity::depends_on` on a `Resource` already ordered
  a child after its parent; `perform()` never read it when building the
  `Create`/`Update` request, so a manifest describing a tree created it
  flat. Resolved through the same id map §27.6.1's role bindings resolve
  `role`/`resource` keys through.

- **`resource_type` is stated, or the manifest is refused — never silently
  `"folder"`** (dogfooding plan §13 row 17). `CreateResourceRequest.resource_type`
  is required by the server's schema; a `Resource` manifest entity that
  leaves it empty is now refused by `validate()` before any request, rather
  than defaulting to a value the contract never states.

- Group's and ServiceAccount's own `Update` no longer sends `description`
  unconditionally. Before the two additions above, `Update` was reachable
  only via a real description difference; now a role-binding difference
  alone can also produce it, and sending `description: ""` in that case
  would have cleared the server's real description. Both branches send or
  skip the field based on whether the manifest states one, and skip the
  PUT/PATCH entirely — never an empty no-op — when it does not.

- **A manifest that states `inherit: true` explicitly is no longer refused.**
  §27.6.1 item 2 says `inherit` "default[s] to `true`" and forbids only
  *sending* `inherit: true` on the wire ("so that an inheritable binding's
  body stays byte-for-byte a pre-1.51 body") — it does not forbid a manifest
  from stating it. `validate()` briefly (this same contract-1.51 landing, not
  a prior release) refused any binding with `inherit: true` stated, which was
  a deviation from the contract rather than the contract's own rule. Fixed:
  a stated `true` is now accepted and planned identically to an omitted
  field, and still never reaches `assign_to_*`'s body — only an engaged
  `false` does.

- **A role-side role listing no longer throws on a server that predates
  `inherit`** (CONTRACT.md §27.13 S-10 rule 3). `roles().list_groups()`,
  `list_users()` and `list_service_accounts()` decoded `inherit` with
  `j.at("inherit")`, which `openapi.json` marks required because a
  contract-1.51 server always sends it — but a server older than 1.51 sends
  nothing, and the `j.at(...)` throw failed the **whole** listing rather than
  the one field, surfacing as `NetworkError` (`management_transport.hpp`).
  Fixed in the generator (`scripts/gen_management.py`), so a regeneration
  from a future registry keeps the fix: the three role-side types are now
  generated exactly like the subject-side `RoleAssignment` already was, with
  the absent-means-inherits `inherits()` accessor this same rule requires.
  See the Breaking entry above for the type change this forces.

- **A manifest's failed rebind now reports the restore's own outcome**
  (CONTRACT.md §27.6.1: "If the assign fails, the SDK MUST attempt to assign
  the previous binding again … and report both outcomes"). The restore was
  already attempted; its result was silently discarded
  (`catch (const AxiamError&) {}`) and the original failure rethrown
  unchanged, so a caller reading `ApplyReport` had no way to tell a restored
  tenant from one left holding neither binding. `ApplyReport` gains
  `restore_attempted`, `restore_succeeded`, `restore_error` and
  `failed_binding` — additive fields, defaulted to
  `false`/`false`/disengaged/disengaged, so a caller compiled against the
  pre-fix report still reads `failed`/`failure` exactly as before.

- **`authenticate_device()` sends no request body** (CONTRACT.md §6.1 rule
  6: "issues `POST /api/v1/auth/device` with no request body"). Previously
  sent `Content-Type: application/json` with a body of `{}`. Two independent
  causes, both fixed: `client.cpp` stated the header and body explicitly, and
  (found while fixing the first, and verified against a real loopback TLS
  server rather than the fake transport, which cannot see it) libcurl
  defaults an unstated `Content-Type` to `application/x-www-form-urlencoded`
  on its own whenever `CURLOPT_POSTFIELDS` is set, even to an empty buffer —
  `http_curl.cpp` now suppresses it for any body-less non-`GET` request that
  states no `Content-Type` of its own.

### Breaking

- **`TokenAuthenticator::authenticate()` now enforces CONTRACT.md §10.1 rule
  9.** This is the default, no-evidence entry point — the one `AxiamUser`,
  the §11 declarative-helper macros, `guard_authenticator()` and every
  `AxiamGuard` built from it reach. It previously never inspected a token's
  `cnf` claim at all, so a certificate-bound token (exactly what
  `authenticate_device()` mints, §6.1 rule 9) or a DPoP-bound one verified as
  an ordinary bearer token through every guard built on it — the
  SEC-071/SEC-080 shape §10.1 exists to close. An **unbound** token (no
  `cnf`, the overwhelming majority of any deployment that has not turned on
  mTLS or DPoP) is unaffected. A resource server that intends to accept
  bound tokens now calls `authenticate_sender_constrained(token,
  presented_thumbprint)` instead, passing the peer certificate's thumbprint
  from its own TLS layer.

- **`RoleGroupAssignment::inherit`, `RoleServiceAccountAssignment::inherit`
  and `RoleUserAssignment::inherit` widen from `bool` to
  `std::optional<bool>`**, each gaining an `inherits()` accessor (CONTRACT.md
  §27.13 S-10 rule 3) — the same shape `RoleAssignment::inherit` already had.
  Source-breaking for any caller reading `.inherit` directly as a `bool`:
  read `.inherits()` instead, never `.inherit.value_or(false)`. Forced by the
  fix below — a `roles.list_users` / `_groups` / `_service_accounts` decode
  that tolerates an absent `inherit` has nowhere to put "absent" in a plain
  `bool`.

- **`authenticate_device()` sends no `Content-Type` on the wire, in addition
  to no body** (CONTRACT.md §6.1 rule 6). Previously sent
  `Content-Type: application/json` with a body of `{}`. A caller's own test
  double for `POST /api/v1/auth/device` that asserted on either is now
  asserting on bytes this SDK no longer sends.

### Declined

- **`validate_token` / `introspect_token`** (CONTRACT.md §1.1.1, contract
  1.51) and **`get_user_info`** (§1.1) — all three are gRPC-only by §1's
  locked vocabulary. This SDK ships no gRPC transport at all (unchanged
  since before 1.51), so all three are documented deferrals, per §1.1.1 rule
  7 / §1.1 rule 6 — never a REST substitution (`POST /oauth2/introspect`
  authenticates a registered OAuth2 client and is outside the SDK
  vocabulary in any case).

- **`role → permission` grant reconciliation** in the manifest, and the
  **`users`/`scopes`** manifest namespaces — the pre-existing flat-entity
  tier gap (§27.10), unchanged by this contract version. The three §27.6.1
  additions this release ships (`metadata`, the two-shape binding,
  `service_accounts`) do not close it; a consumer needing either still uses
  the imperative surface for that piece.

- **`webhooks`** in the manifest — unimplemented, per §27.6's own note that
  no consumer has asked for it; unchanged.

- **§6.1 rule 7 as a compile-time gate.** `authenticate_device()` on a client
  built without `with_client_cert()` is refused at run time (`AuthError`,
  zero wire calls), the rule's fallback form. A compile-time gate would
  mean splitting `Client` into two types, because the certificate is one
  option on the single `Client::Builder`.

## [1.0.0-beta16] - 2026-09-19

### Added

- Resource-server helpers (CONTRACT.md §28, contract 1.48)

- **MCP resource-server helpers (CONTRACT.md §28, contract 1.48).** The
  resource-server half of the Model Context Protocol authorization handshake:
  `protected_resource_metadata()` builds and validates the RFC 9728
  protected-resource metadata document, `bearer_challenge()` builds the RFC
  6750 `WWW-Authenticate` value, and `AxiamGuard` / `require_access` gain an
  opt-in overload that attaches the challenge to a 401 / 403 automatically.
  AXIAM is the authorization server and implements none of this; your MCP
  server is the resource server, and this is its side. No operation performs
  network I/O (§16's retry and §9's single-flight refresh do not apply), and
  nothing here is a source of truth about a token — whether a request is
  authorized stays §10's and §11's decision, unchanged.

  ```cpp
  const auto metadata = axiam::protected_resource_metadata({
      "https://mcp.example.com/mcp",
      {"https://axiam.example.com"},
      {"mcp:read", "mcp:tools"},
  });

  axiam::AuthenticatorOptions options;
  options.expected_audience = metadata.document.resource;      // §10.1 row 6 — no second option
  options.resource_metadata_url = metadata.metadata_url;        // turns §28 on
  axiam::TokenAuthenticator auth(client.jwks(), tenant_id, options);

  axiam::AxiamGuard<MyRequest> guard(
      auth.guard_authenticator<MyRequest>(extract_token),
      auth.mcp_challenges(), has_credential_probe);
  ```

  **Opt-in and off by default, and the regression proves it.** With
  `resource_metadata_url` unset, `AxiamGuard`'s single-argument constructor
  and `require_access`'s pre-existing overloads are byte-for-byte what they
  were before this change — no `WWW-Authenticate` on any response, no status
  changed. `tests/test_mcp.cpp` asserts the header's *absence* explicitly
  rather than the status, because a 401 that grew a header is still a 401.

  **`expected_audience` MUST be set when `resource_metadata_url` is, and this
  is impossible to misconfigure rather than merely documented**:
  `TokenAuthenticator`'s constructor refuses the pair with
  `std::invalid_argument`, naming both options, before any request is served
  (§28.5 rule 2).

  **C++ has no router**, so there is no `serve_protected_resource_metadata`
  function (§28.3's carve-out); the README documents the Crow and Pistache
  adapters that serve the derived path by hand from
  `ProtectedResourceMetadataDocument::to_json()`, and
  `is_metadata_document_request()` / `check_mcp_configuration_matches()` are
  the two helpers those adapters call.

  **Tests**: §28.9's five required tests in `tests/test_mcp.cpp` — document
  shape and validation negatives; challenge quoting and its refusals; a 401
  carrying the challenge (via `AxiamGuard`, since this SDK has no request
  pipeline to drive); a 403 `insufficient_scope` (via `require_access`); and a
  token whose `aud` is not this resource, refused identically to a
  general-purpose `axiam:user` token — plus the off-by-default regression.

  **Contract**: `CONTRACT.md` is re-synced (§28, plus the unrelated §12/§27
  changelog entries the same branch carries) from the `ilpanich/axiam`
  `claude/t21-2a-public-clients` branch, which is ahead of `axiam`'s `main`
  until T21's MCP-authorization phase lands there. `openapi.json` is
  deliberately **not** re-synced to that branch tip in this change — it
  carries unrelated, pre-existing contract deltas (new discovery paths, a
  dynamic-registration surface) whose `management-registry.json` companion
  moved with it, and pulling either in would force a full §27 regeneration
  this task does not otherwise touch. This SDK has no `proto/` directory:
  §28 is REST-only here, and this SDK implements no gRPC surface for a
  `.proto` file to describe (README's existing gRPC scope note already
  applies). No §28 operation reads either vendored artifact — both are pure
  local computation over caller-supplied strings. **That deferred re-sync now
  has a name and a schedule: F-28-01 below.**

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Record the two clauses written down for this port, and F-28-01 (T21.9 T9d)

- **Two contract clauses this port had to read around are now written down**
  (contract 1.49, CONTRACT.md §28.11 rows R-8 and R-10, T21.9 T9d).

  **§28.5 rule 4 now provides for `require_auth()`'s scope boundary.** This
  port left bare `require_auth()` and `require_access()` without a challenge
  because both take an already-resolved `std::optional<AxiamUser>` and have no
  request to ask whether a credential was ever presented — only `AxiamGuard`,
  which sits at the credential-extraction boundary and holds a
  `CredentialProbe`, can tell §28.4's vector 1 from vector 2. The PHP port's
  `AccessEnforcer::enforceAuth()` is in exactly the same position for exactly
  the same reason. The cross-SDK review judged the boundary forced rather than
  chosen, and rule 4 now states it: such a helper's missing-identity 401
  carries no challenge, is reachable only where the §10 guard did not run, and
  is recorded in that SDK's §28.10 row. No code change here — the README
  already calls it "a deliberate scope boundary", and it now has a clause to
  point at.

  **§28.7 now states that "raises the SDK's `ValidationError`" is a
  per-language mapping.** This port's use of `std::invalid_argument` — because
  `axiam::ValidationError` in `management.hpp` specifically denotes a *server's*
  400/422 on the management surface, and because reusing it would have pulled
  the ~5,000-line management surface into every `<axiam/guard.hpp>` consumer —
  is conformant. §28.6 forbids inventing a type *for §28*, not using the one a
  language already has for a local, pre-request refusal.

- **§28.3 rule 1's `Content-Type` now binds the media type rather than the
  header verbatim** (contract 1.49, §28.11 row R-4). Reported by the TypeScript
  reference against Fastify; it does not affect this SDK, which ships no router
  and whose README states the six §28.3 response rules at the adapter.

- **F-28-01 — `CONTRACT.md` (1.49), `openapi.json` and
  `management-registry.json` re-synced from a merged `main`** (CONTRACT.md
  §28.11 row R-1, contract 1.49's vendoring rule). This repository declined the
  T9c phase-branch `openapi.json` re-sync, and contract 1.49 made that decision
  normative. All three artefacts are now byte-copies of `ilpanich/axiam`
  `main` @ `e4c62180e`, after Phase 21 landed there:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.49) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  No `proto/` directory exists here to re-sync. The §27 management surface is
  regenerated in the same commit with `python3 scripts/gen_management.py`,
  nothing hand-edited: **160 → 162 operations across the same 24
  namespaces**. Because this repository skipped the phase-branch re-sync, the
  regeneration also picks up the T21.2–T21.5 schema additions the other SDKs
  took then:

  - `oauth2_clients()` gains `create_registration_token`
    (`POST /api/v1/oauth2-clients/registration-tokens`) and
    `list_registration_tokens` (`GET` on the same path) — the T21.4
    initial-access tokens for RFC 7591 dynamic client registration — with the
    models `CreateRegistrationTokenRequest`, `CreateRegistrationTokenResponse`
    (carries the one-time `initial_access_token`) and
    `RegistrationTokenResponse`.
  - `TokenEndpointAuthMethod::None` (T21.2 public clients) and a new
    `ManagedBy` enum (`Admin`, `Dcr`, `Cimd`, plus `Unknown`).
  - `OAuth2ClientResponse` gains the required `allowed_resources` (RFC 8707)
    and `managed_by`, and the optional `last_authorized_at`;
    `CreateOAuth2ClientRequest` and `UpdateOAuth2ClientRequest` gain an optional
    `allowed_resources`.
  - `OidcPolicy`, `SetOrgSettings` and `TenantSettingsOverride` gain the
    optional `dcr_allowed_redirect_hosts`, `dcr_allowed_scopes`,
    `dcr_max_clients`, `dcr_unused_client_ttl_days`, `dynamic_registration`,
    `external_client_allowed_resources` and `cimd` (the new `CimdPolicy`,
    T21.5 client ID metadata documents).

  The only hand-written follow-up is the minimal `OAuth2ClientResponse`
  fixture in `tests/test_management_models_optional.cpp`, which now carries
  the two new required members and nulls `last_authorized_at`, plus the "160
  operations" counts in the README, `axiam.hpp`, `client.hpp` and a test
  comment. The README's conformance statement already names §28 and no
  contract version, so it is unchanged.

### Fixed

- 1.50 — initial_access_token becomes Sensitive<std::string> (#480)

### Breaking

- **`CreateRegistrationTokenResponse::initial_access_token` is now
  `Sensitive<std::string>`, was `std::string`** (CONTRACT.md §27.5, contract
  1.50, #480). The RFC 7591 §1.2 initial access token is returned exactly once
  and never retrievable, but it was missing from the registry's curated
  `(schema, field)` table, so the generator emitted a bare `std::string` and
  the credential appeared in every stream and log rendering of the model — the
  leak §7 rule 1 and §27.5 exist to prevent.
  `management-registry.json` now publishes
  `sensitive_response_fields: ["initial_access_token"]` for
  `oauth2_clients.create_registration_token`, making it the **fifteenth**
  §27.5 operation, and `scripts/gen_management.py` wraps the member like the
  fourteen before it.

  Migration — read the token through the explicit reveal, at the one point of
  use:

  ```cpp
  auto created = client.management().oauth2_clients().create_registration_token(body);
  // before: const std::string token = created.initial_access_token;
  const std::string& token = axiam::detail::reveal(created.initial_access_token);
  ```

  There is deliberately **no** plain-`std::string` accessor kept alongside it:
  the plain accessor is precisely the leak (contract 1.50). `to_json` /
  `from_json` go through `detail::reveal` and the `Sensitive` constructor, so
  the JSON on the wire is unchanged — `openapi.json` did not move, and there is
  no `proto/` here to move (§1.1).

- **`CONTRACT.md` (1.50) and `management-registry.json` re-synced from a merged
  `main`** — byte-copies of `ilpanich/axiam` `main` @ `da94e1d04`:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract 1.50) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |

  `openapi.json` (`b75e30eaa3597d2e1063bb50e7c0e469634ba60b`) is unchanged and
  was not touched. The §27 surface is regenerated in the same commit with
  `python3 scripts/gen_management.py`, nothing hand-edited — still **162
  operations across 24 namespaces**, the one member above being the only
  generated change (plus the §27.5 rule 3 once-only note on
  `create_registration_token`). The README's conformance statement names no
  contract version, so it is unchanged.

- **`OAuth2ClientCreatedResponse::client_secret` is now
  `std::optional<Sensitive<std::string>>`** (was `Sensitive<std::string>`).
  This is §27.8 generator output from `ilpanich/axiam` `main` @ `e4c62180e`
  (the F-28-01 regeneration above), not a hand edit, and it aligns C++ with
  the other ten SDKs, which took the same shape in the T21.9 re-sync. T21.2
  lets a client register with `token_endpoint_auth_method: none`; such a
  public client is issued no secret, and the server omits the member rather
  than sending `""`. Every confidential registration still carries it. Code
  that read `created.client_secret` directly must now test it first, e.g.
  `if (created.client_secret) { store(*created.client_secret); }`.

## [1.0.0-beta15] - 2026-09-15

### Added

- Sign-CSR certificates and passkey first-login setup (F-1) (#61)

- **CONTRACT.md §27 — `certificates().sign_csr()` (contract 1.45).**
  `POST /api/v1/certificates/sign-csr`, generated by `scripts/gen_management.py`
  from the re-vendored registry like every other operation on this surface: the
  management operation count moves 159 → 160 across the same 24 namespaces, and
  the surface test asserting that number (`tests/test_management_generated.cpp`)
  moved with it.

  The response is the **existing** `Certificate` model, deliberately not
  `GeneratedCertificate` — whose `private_key_pem` field is mandatory and would
  always be absent here, since the key stays with whoever generated the CSR and
  AXIAM never sees it. A model round-trip test in
  `tests/test_management_semantics.cpp` asserts `Certificate` carries no
  private-key field in either direction, and that a server response carrying a
  stray one is not silently absorbed. `SignCertificateCsrRequest` is generated,
  not hand-written: the vendored registry already carries its request schema.

- **CONTRACT.md §24.1 / §25.2 rule 2 — a passkey or security key as the first
  factor (contract 1.45).** `webauthn_setup_register_start()` /
  `webauthn_setup_register_finish()`, the WebAuthn twin of `mfa_setup_enroll()`
  / `mfa_setup_confirm()`: reached exactly where the TOTP pair is (when
  `LoginResult::mfa_setup_required` is set), taking the same setup token as
  their only credential, and `finish` adopting a session exactly as
  `mfa_setup_confirm()` does — including clearing the §17 decision memo,
  because it **is** the completion of the login the tenant's MFA policy
  interrupted.

  **Neither call carries this client's session credential, even when one is
  configured** — the setup token is the only credential §24.1 permits on
  either request. For this SDK's cookie-jar transport (§4) that is not free:
  `CurlTransport::perform_isolated()` routes both calls off the pool's shared
  handles onto a fresh, unshared handle with no cookie engine at all, so a
  session cookie already sitting in the jar is never replayed — and, because
  `finish` still needs to *adopt* the session its own response sets, any
  `Set-Cookie` it receives is merged back into the shared jar explicitly
  (`CurlTransport::merge_into_shared_jar()`) rather than relying on an engine
  that was deliberately not there for the outgoing half. Both properties are
  asserted against the real libcurl transport in
  `tests/test_integration_curl.cpp`, not only against the in-memory fake, since
  the fake has no cookie jar to leak a session out of in the first place.

  `setup_token` follows `state_token` into `Sensitive<std::string>` (§7, §24.5,
  §25.3).

### Changed

- Re-vendor CONTRACT.md at 1.46

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `axiam::RevocationFeed` in a new `<axiam/revocation.hpp>`, set as
  `AuthenticatorOptions::revocation_feed`.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you set it: the field is null by default and the
  authenticator is exactly the one it was. It never fetches on the request path
  after the first call, and a feed that is down is not retried on every request
  (the interval runs from the last *attempt*). And it never fails closed: an
  unreachable feed, a non-`200`, an unparseable body or an unknown `alg` all
  behave exactly as no feed at all, and specifically not as an empty list, which
  would assert that nothing has been revoked. A token with no `sid` is never
  matched against it, and there is no fallback to `jti`. `RevocationFeed` is
  thread-safe, so one instance can serve several authenticators.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and the retry
  policy already honoured `Retry-After` as a floor. Both halves are asserted
  through the public surface with a wire count, because a retry policy nobody
  exercises that way is the failure §16.7 exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. Both `preferred_endpoint` overloads apply it,
  so no call site changed; it is per endpoint, and a client built without
  `with_client_cert` never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Absorb the contract 1.42 behavioural changes (§21.5, §26, RFC 9449)

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **`dpop_jkt` on `oidc_par()` (SDK contract 1.42, RFC 9449 §10.1).** A new
  optional sixth argument, sent on the push only when set (§12.1: an optional
  field the caller did not supply is omitted, never sent empty).
  `CONTRACT.md` §21.9 records this SDK as generating no DPoP proofs and
  declining §21.7.2 verification, so the thumbprint is the **caller's**,
  computed over the caller's key — accepting it is what lets an application
  that does DPoP itself use PAR. No proof generator and no proof verifier were
  added.

  Of the eleven members contract 1.42 added to the `PushedAuthorizationRequest`
  schema, this is the only one this SDK sends. `request_uri` is deliberately
  unreachable: RFC 9126 §2.1 makes it the one authorization parameter a client
  MUST NOT push, and upstream models it so the server can *refuse* it — a
  client able to send it is a client able to chain one pushed request into
  another. The other nine (`acr_values`, `claims`, `claims_locales`, `display`,
  `id_token_hint`, `login_hint`, `max_age`, `prompt`, `ui_locales`) are
  additive optional surface, not part of this re-sync.

- **Two RFC 8414 discovery members (SDK contract 1.42).** `OidcConfiguration`
  gains `code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`, both appended with a
  default so existing aggregate use keeps compiling. Both are informational
  only: §12.5 pins this SDK to `S256` and §12.1 rule 3 keeps it on
  `client_secret_post`.

  `openapi.json` marks both **required** as of 1.42; this model reads them as
  absent-able anyway, so **empty means the member was absent, never
  `["S256"]`**. CONTRACT §21.5 gives the reason — RFC 8414 defines no default
  for `code_challenge_methods_supported` — and the struct must keep parsing a
  non-AXIAM OP's document, which a required reading would reject.
  `acr_values_supported`, `claims_parameter_supported` and
  `request_parameter_supported` were deliberately *not* added: these structs
  model a curated subset (they model no `dpop_signing_alg_values_supported`
  either), and widening further is new surface rather than a re-sync.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  member (the new `MtlsEndpointAliases`), and the §12 operations now prefer an
  alias over the top-level entry of the same name on any call made over mutual
  TLS — that is, from a client built with `with_client_cert`. Five operations
  reach the token endpoint (`oidc_exchange`, `oidc_refresh`,
  `login_client_credentials`, `device_poll`, `token_exchange`), plus
  `introspect`, `revoke`, `device_authorize` and `oidc_par`.

  A disengaged member means "this deployment terminates mutual TLS on the
  issuer's own host", never "mTLS is unsupported": a client without it keeps
  using the conventional endpoints instead of failing. Every member of
  `MtlsEndpointAliases` is itself optional, so an endpoint a partial object does
  not name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

  The new member is appended with a default, so existing aggregate use keeps
  compiling.

### Changed

- Close the branch-coverage gap, and fix the two defects it exposed

- Re-vendor CONTRACT/openapi/registry at 1.42 and regenerate §27

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at **SDK contract 1.42** — two revisions, 1.40 → 1.42. The
  registry goes from 155 to **158 operations across 24 namespaces**: three new
  `privacy` routes (`list_consents`, `grant_scope_consent`,
  `withdraw_scope_consent`) for `/api/v1/account/consents` and the OIDC-scope
  consent pair. The §27 surface was regenerated with
  `python3 scripts/gen_management.py`; six schemas are new (`Address`,
  `AuthnRequestParamsMode`, `ConsentView`, `GrantScopeConsent`, `OidcPolicy`,
  `UserInfoPostForm`) and twelve changed, of which everything in the management
  surface is generated rather than hand-written.

  `proto/` is byte-identical upstream and was not touched. The REST
  `UserInfoResponse` gained seventeen members over the two revisions and **no
  SDK change follows**: CONTRACT §12.3 rule 5 has SDKs deliberately not call
  `/oauth2/userinfo`, this SDK models no such type, and the gRPC
  `GetUserInfoResponse` it does care about is unchanged.

- The generated §27 prose no longer hardcodes an operation count.
  `scripts/gen_management.py` interpolates it from the vendored registry, so a
  re-vendor cannot leave the shipped headers documenting the old number — they
  had said "147" through two re-vendors that took the real count to 155. The
  hand-written mentions in `README.md`, `include/axiam/axiam.hpp`,
  `include/axiam/client.hpp` and the CI comment were corrected to 158 the same
  way the surface itself was.

### Fixed

- Send the resolved tenant on the PAR redirect, not the advertised one

- **`tenant_id` is no longer sent twice to a tenant-scoped endpoint
  (SDK contract 1.42).** Discovery now publishes the tenant *inside* the
  advertised token / revocation / introspection / device-authorization / PAR
  URLs whenever the discovery request named a tenant or the deployment sets
  `oauth2_default_tenant_id` (upstream `tenant_scoped()` in
  `crates/axiam-oauth2/src/oidc.rs`); it did not before. This SDK appended its
  own resolved `tenant_id` unconditionally, so against such a document the
  parameter went on the wire as `?tenant_id=A&tenant_id=B` — and which of the
  two a server reads is not something a client may leave to a query parser.

  The internal `with_tenant()` now *replaces* any `tenant_id` the endpoint
  already carried and keeps every other query parameter, per RFC 6749
  §3.1/§3.2, which require a client to retain the endpoint's own query
  component. The resolved value wins on disagreement: it is the tenant the
  caller or session actually authenticated against, and a deterministic winner
  beats a silent one. `userinfo_endpoint` and `jwks_uri` are never
  tenant-scoped by the server and are unaffected, and `logout_url()` never
  added a `tenant_id` of its own, so it could not double one.

- **The PAR redirect carries the `tenant_id` the push was made under.**
  §26.2 rule 2 drops the authorization endpoint's query so an inline
  authorization parameter cannot be smuggled alongside the pushed copy.
  Dropping `tenant_id` with it sends a browser that has no session — and
  therefore no tenant of its own — to an unrouted endpoint: a 401 on a request
  that was pushed correctly.

  The **resolved** tenant is sent, not the one the document happened to carry.
  `oidc_discover()` fetches `/.well-known/openid-configuration` with no tenant
  of its own, so a multi-tenant deployment that sets no
  `oauth2_default_tenant_id` serves a document naming no tenant at all;
  carrying over only what the document published would fix a scoped deployment
  and leave that one at the same 401. It is also the only correct value where
  the two differ — a `request_uri` is valid for exactly the tenant that minted
  it.

  `tenant_id` is routing rather than an RFC 6749 §4.1.1 authorization
  parameter, so the pushed request holds no counterpart for it to be confused
  with. Every other query parameter is still dropped.

### Breaking

- **The ID token no longer carries `email`, `tenant_id` or `org_id`
  (SDK contract 1.42, OIDC Core §5.4).** This is a change in what the AXIAM
  server emits, not in this SDK's API: `IdTokenClaims::email` and
  `IdTokenClaims::tenant_id` now read `std::nullopt` after every AXIAM login.
  Verified upstream in `crates/axiam-auth/src/token.rs` — all three fields are
  `Option` and hard-wired to `None`. The OpenID Foundation suite names both
  cases directly (`EnsureIdTokenDoesNotContainNonRequestedClaims: id_token
  contains non-requested claim 'tenant_id'`,
  `EnsureIdTokenDoesNotContainEmailForScopeEmail`): OIDC Core §5.4 puts
  scope-requested claims at UserInfo for the authorization-code flow, and an ID
  token is routinely forwarded as proof of an authentication event, so anything
  in it travels further than the relying party that asked for it.

  **Nothing was removed from this SDK.** Both fields and the code that parses
  them stay, deliberately: deleting them would lay a source break on top of a
  behavioural one, and this SDK is pointed at non-AXIAM OPs that do still send
  `email` in an ID token. Each field now documents that AXIAM no longer emits
  it and names where the value lives instead. `org_id` was never modelled on
  this struct and still is not; §12.1's open claim set keeps it reachable
  through `IdTokenClaims::raw_claims_json`.

  Migration — neither destination moved, and the ID token was only ever a third
  copy of them:

  | was | read instead |
  |---|---|
  | `tokens.id_claims->email` | `login.user->email` on the `LoginResult` from `Client::login()` |
  | `tokens.id_claims->tenant_id` | `login.user->tenant_id` — the **access-token** claims, which CONTRACT §5.2 always specified |
  | (`org_id`) | `login.user->org_id` |

  Both identifiers are also always-present members of UserInfo.
  `TokenAuthenticator` is **unaffected**: it reads `tenant_id` from the *access*
  token and never looked at an ID token. Code written as
  `if (claims->tenant_id)` keeps compiling and now takes the false branch; code
  that assumed the claim was always engaged sees `std::nullopt` rather than an
  empty string, which is the distinction the regression test in
  `tests/test_oidc.cpp` pins.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it, so
  `python3 scripts/gen_management.py --check` was red from that release
  onward and a caller could neither read nor set the new policy.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- **The four public login-provider operations (CONTRACT §12.1, contract 1.38).**
  `Client::sso_providers()`, `Client::sso_start_oauth2()`,
  `Client::sso_complete_oauth2()` and `Client::sso_complete_handoff()` bring §12
  to thirteen operations, under the snake_case names §12.2 reserves for C++.
  They are what a login *page* needs: which "Sign in with X" buttons to render,
  and how to finish the two flows that cannot set a `SameSite=Strict` cookie on
  their own response. `FederationProvider` models the public provider shape
  faithfully, including the nullable `button_icon` data URL, `has_bundled_mark`
  and `inherited`; `kHandoffQueryParam` and `kHandoffCodeTtlSeconds` carry the
  handoff mechanism's two constants.

  Five rules are load-bearing, and each has a test.

  - **An empty vector is a success, and the only success there is** (note 9). An
    unknown organization, a known one with no providers, and a request naming no
    organization at all all answer `200` with an empty array. `sso_providers()`
    never turns that into a not-found error and never refuses client-side for
    missing workspace context — a client-side `400` would restore exactly the
    two-valued organization-slug oracle the empty list exists to remove.
  - **`protocol` selects the start operation, never `provider_kind`** (note 10).
    It is the wire string rather than an enum, so a protocol the server adds
    later cannot fail the parse of the whole list; an entry with no `id` or no
    `protocol` is dropped rather than failing the listing.
  - **PKCE on the OAuth2 path is generated and held server-side** (note 11). No
    verifier and no challenge is computed or sent.
  - **A handoff `401` is terminal** (note 12). The redemption is issued exactly
    once and never retried.
  - **A `400` is a configuration error** (rule 12a, new at 1.38). §2 puts it on
    the `NetworkError` row, as distinct from the `AuthError` a `401` gets, and
    it is not retried.

### Changed

- §12.1: the four public login-provider operations (contract 1.38) (#54)

- Publish the real version, not a Doxyfile literal stuck at alpha8

- **Re-vendored contract 1.38.** `CONTRACT.md`, `openapi.json` and
  `management-registry.json` are byte-for-byte copies of the `sdks/` sources in
  [`ilpanich/axiam`](https://github.com/ilpanich/axiam) (ilpanich/axiam#398);
  `opaque-test-vectors.json` did not change. The §27 management surface was
  regenerated with `scripts/gen_management.py`, as §27.8 requires whenever the
  vendored artifacts move: `openapi.json` gained fields on the
  federation-config schemas.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  every request sends `impl.tenant_header` under `X-Tenant-ID`; no endpoint is
  special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations across `roles()`, `groups()` and `service_accounts()`, with the
  `AssignRoleToServiceAccountRequest`, `RoleServiceAccountAssignment` and
  `AddServiceAccountMemberRequest` models they need.
  `roles().unassign_from_service_account()` takes the same optional `resource_id`
  query parameter as the user and group unassign calls: omitting it removes the
  *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `UserInfo` gains `principal_tenant_id`,
  `principal_tenant_slug`, `org_id` and `reachable_tenant_ids` — appended after
  `organization_level` and defaulted, for the same reason that one was: every
  existing aggregate initializer still compiles.

  `principal_tenant_id` is filled from `tenant_id` when the server omits it.
  Absent means *equal*, not unknown: a server older than 1.34 cannot switch the
  acting tenant either, so the fallback is the only value the field could have
  had. Read `org_id` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenant_scope`
  appears on the three assignment request structs and on the assignment objects
  the read paths return. Disengaged means unrestricted, which is what every
  assignment written before the field existed already meant.

  `reachable_tenant_ids` pairs with it on `UserInfo`: a narrowed
  organization-level principal still reports `organization_level == true`, so an
  application gating a tenant switcher on that flag alone offers tenants the
  server refuses at the header.

- **`Client::opaque_enrollment_for_self()`** — see below.

### Changed

- `parse_user()` is now shared (`axiam::detail`) rather than duplicated. The
  `mfa_setup_confirm` path had its own hand-rolled reader, and §25.2 rule 2 makes
  that call the completion of a login — so the copy was a second place for
  §5.2.2's "absent means equal" fallback to be forgotten.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `opaque_enrollment()` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `opaque_enrollment_for_self()` seals against the principal tenant captured at
  login (naming it by id and sending no `tenant_slug`, which would otherwise
  out-vote the id server-side) and is what a self-service password change must
  call. It throws a `NetworkError` before any login has completed, because there
  is nothing to seal against then and falling back to the acting tenant is the
  bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). The generated guard for an optional member is `if (value.field)`, which
  an *engaged* `std::optional` holding an empty vector passes — and an empty vector
  is exactly what building the field from a filtered collection produces for "no
  tenants named". `scripts/gen_management.py` now emits
  `if (value.tenant_scope && !value.tenant_scope->empty())` for that one field.

  The allowlist is one field wide on purpose: elsewhere an empty array is
  meaningful — a replacement body clearing a list — and `test_contract_135` pins
  that an `UpdateWebhookRequest` with `events = {}` still sends `"events":[]`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly acts on
the principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends are left as they are, being out of scope for a
contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Re-vendor the 1.0.0-beta03 spec stamp

- Pin actions by digest, attest the release tarball, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary builder:

  ```cpp
  Client::builder().base_url(url).tenant_slug("organization").org_slug("globex").build()
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Refuse a blank tenant_slug instead of sending it as ""

- **`Client::Builder::build()` now refuses a blank `tenant_slug`, `tenant_id` or
  `org_slug`** (CONTRACT.md §5, §5.2.1 rule 2). The §5 check tested only
  `has_value()`, and an engaged `std::optional<std::string>` holding `""`
  satisfies it — so `.tenant_slug("")` built a client that put
  `tenant_slug: ""` on the wire on every login.

  Nothing can carry an empty slug, so the server resolved nothing; on
  `/auth/opaque/login/start` it failed on the workspace *before* the tenant's
  OPAQUE mode was read, so the `404` of §23.4 rule 10 never arrived, this SDK
  had no fallback to take, and sign-in failed even against a tenant with OPAQUE
  **disabled** — answered as "invalid credentials", which sends a user off to
  reset a password that works.

## [1.0.0-beta02] - 2026-08-28

### Added

- **CONTRACT.md contract 1.31 — list search, the truthful resend, and organization scope.**
  The vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-synced
  from `axiam@main`, and four behaviours follow from them.

  **`PageRequest` gained a third member, `search` (§27.4 rule 4).** All twenty paginated
  operations accept an optional free-text term, matched case-insensitively by the
  **server** against the identifying fields of whatever is being listed — a name or
  username, plus the record id, so a UUID pasted out of a log line finds its row.
  `Page<T>::total` then counts *matches*, not rows.

  It lives beside `offset` and `limit` rather than becoming an extra argument on twenty
  `list` methods, and that is what makes `next()` — and so `Page::next_request()` — carry
  it across a whole walk. An argument has nowhere to live between one request and the
  next, so a walk built on one would return the matches followed by the unfiltered tail.
  Appended last and defaulted, so every existing `PageRequest{0, 50}` still compiles and
  still means "unfiltered".

  An empty or all-whitespace term is the same request as none: no `search` parameter at
  all. The new `PageRequest::normalize_search()` is that normalisation, exposed because it
  is the one piece a caller can observe going wrong. The term is trimmed but never
  truncated — the server caps its length, and a client-side cap the server would not have
  applied is a silently different query the caller cannot see.

- **`Client::resend_own_verification()` (§25.1, §25.7).** `POST
  /api/v1/users/me/resend-verification`, session-authenticated, taking **no address** —
  the server reads it off the caller's own record, and the signature deliberately offers
  no way to name a different one. Throws `AuthError` client-side, with no wire call, when
  there is no session.

  It does not replace `resend_verification()`, and neither is routed to the other. The
  unauthenticated one takes an address from an anonymous caller, so it must answer
  identically whether the address exists, is already verified, or is rate-limited:
  anything else is an oracle for which addresses have accounts. This one is asked by a
  caller already signed in to the account it is asking about, so it tells the truth — a
  `409` raises `AuthzError` and a `429` raises `NetworkError`, and this SDK does **not**
  fall back to the public endpoint on either (§25.7 rule 2). That fallback would turn both
  failures back into a silent success and restore the bug this operation exists to fix,
  with an extra round trip. Returning means the mail was *enqueued*, not delivered.

- **`UserInfo::organization_level` (§5.2).** True when the account that signed in is an
  organization-level principal — one whose record lives in its organization's reserved
  tenant, so its global grants apply in every tenant there and it can act on a different
  one by sending a different `X-Tenant-ID`, with no re-login.

  An ordinary tenant principal is a principal of exactly one tenant; the same header change
  produces a `403` for it. The flag is what an application checks *before* offering a
  tenant switch, rather than discovering the answer from a failed request. It is derived
  from the response and never asserted: never sent, and `false` when absent or when the
  value is anything but the JSON literal `true` — which is what a server older than
  contract 1.31 answers, and the safe direction. Appended **last** and defaulted, so every
  existing aggregate initializer of `UserInfo` still compiles. `mfa_setup_confirm()`
  populates it too, because that call *is* the completion of a login (§25.2 rule 2).

- **Three §27.11 model additions**, regenerated: `Tenant::kind`
  (`std::optional<TenantKind>`, with the new `standard` | `organization` enum),
  `MtlsTrustAnchorResponse::trusted_anchors` (`std::optional<std::int64_t>` — empty is
  *not* zero: "the listener trusts no CAs" and "there was no listener to ask" are
  different operational states), and `Certificate::bound_service_account_id`.

  That last one is a **projection**, not a member of the certificate: the server resolves
  it for a whole page in one query, so `certificates().list()` populates it and
  `certificates().get(id)` leaves it empty, with no second request to fill it in (§27.11
  rule 4). `scripts/gen_management.py` learned to read the registry's
  `response.projected_fields` and fold such a field onto its base struct as optional — the
  server expresses a projection as an `allOf` of the named base and an anonymous object,
  and a generator that reads only for a `$ref` sees a response with no element name at all.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#49)

- Contract 1.31: list search, the truthful resend, organization scope (#48)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#47)

- Delete the dead PHP helpers the C++ generator inherited

- Remove PHP copy-paste residue from the C++ generator

- Put the §27 namespace handles directly on the client, per §27.2/§27.3

- Finish the §27 management port: examples, drift gate, docs, coverage

- Add the §27.6/§27.7 declarative manifest layer to the C++ SDK

- Add the CONTRACT.md §27 management surface to the C++ SDK

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated enums are now open (§27.11 rule 1).** Every generated enum gained a trailing
  `Unknown` enumerator, and `*_from_wire()` returns it for a value this SDK's copy of the
  spec does not list instead of throwing `std::invalid_argument`.

  Throwing failed the **whole** response — the exception escapes the entire `Page<T>`
  decode, so one field of one row took the whole page down with it, including the rows the
  caller did ask for. That is the failure §27.11 rule 1 exists to prevent, and it is why
  this is a fix rather than a loosening.

  It still never maps an unrecognised value to one of the **known** enumerators: reading a
  new value as whichever enumerator was declared first turns a new server state into a
  wrong one, and on this surface these values gate access. `to_wire(Unknown)` is the empty
  string — which no server value is, so carrying an unrecognised value back into an update
  is refused by the server rather than written as a spelling it never used.

  **A `switch` over one of these enums now needs an `Unknown` arm**, and a `switch` that
  covered every enumerator will warn without one. The pre-existing
  `"an unknown enum value is refused"` test was rewritten rather than removed, under a
  name that records the inversion, and it kept the two assertions the old one was really
  making.

- **CONTRACT.md §27 — the management API.** 146 operations across 24 namespaces,
  reached through namespace handles hung off `client.management()`
  (`client.management().service_accounts().rotate_secret(id)`), which is the form
  §27.3's table specifies for C++.

  The models, the JSON hooks and one raw call per operation are **generated** by
  `scripts/gen_management.py` from the vendored `management-registry.json` and
  `openapi.json`; the output is committed, so building this library still needs
  no code-generation step and no Python. A new `management-drift-check` CI job
  re-runs the generator with `--check` and fails on drift — committed generated
  code is only trustworthy if something checks it is current, and without that
  gate a re-vendor adding an operation would leave the SDK shipping a surface
  that disagrees with the contract while every test still passed, because the
  generated tests come from the same stale copy.

  The generated layer sits on the **existing** request path (§27.8): every
  operation inherits §5's tenant/org headers, §6's TLS floor, §9's single-flight
  refresh, §16's retry policy and §19's telemetry. The suite drives the fake
  transport at the bottom of a real client, so an operation that opened its own
  request path fails the tests rather than passing them.

  Hand-written on top: `Page<T>` and `PageRequest` (§27.4 rule 4 — `total` is the
  server's count and is never derived from the page in hand; auto-paging stops on
  an empty page, not a short one), `CallScope` with `in_org()` / `for_tenant()`
  returning a **new** handle (§27.4 rule 3), and the error sub-types (§27.4
  rule 7): `NotFoundError` and `ConflictError` under `AuthzError`,
  `ValidationError` under `NetworkError` and excluded from retry.

  The 24 namespace handles sit **directly on the client** —
  `client.service_accounts().rotate_secret(id)`, which is the form §27.3's C++
  row specifies — and `client.management()` reaches the same handles behind one
  accessor (§27.2 rule 4). The direct accessors forward to `management()`, so the
  "equivalent handles" rule 4 requires is structural rather than two code paths
  agreeing to stay in step; the suite asserts it per namespace by comparing the
  method and path each actually puts on the wire.

  New public headers `axiam/management.hpp` and `axiam/management_manifest.hpp`.
  Deliberately **not** pulled in by the `axiam/axiam.hpp` umbrella: they are
  around five thousand lines of declarations, and most programs authenticate and
  check access without ever administering a tenant. `client.management()` is
  declared in `client.hpp` either way, so the surface is still discoverable from
  the umbrella alone.

- **§27.6/§27.7 declarative manifests.** `ManagementApi::manifest()` gives a
  `ManifestApi` with `plan()` (reads only), `apply()` (stops at the first failure
  and does not roll back), `validate()` and `ordered()`. `AXIAM_MANIFEST(...)`
  plus `AXIAM_RESOURCE` / `AXIAM_PERMISSION` / `AXIAM_ROLE` / `AXIAM_GROUP` are
  §27.7's C++ form — designated-initializer aggregate specs that lower to the
  same `Manifest` value a config file deserializes into, and go through the same
  `plan`/`apply`. Ordering is derived from kind and `depends_on` and is stable
  across runs; omission is never deletion, and `ChangeAction` has no `Delete`
  member at all.

- Three worked examples: `examples/management_basics.cpp`,
  `examples/management_manifest.cpp`, and
  `examples/device_mtls_provisioning.cpp` — the last provisioning an IoT device
  end to end (service account, device certificate from the tenant signing CA,
  certificate binding, mTLS trust anchor) and then authenticating as it over §6.1
  mTLS from a second client.

- **Coverage floor 96 → 98.** The §27 surface adds ~5,000 instrumented lines,
  which moves this number on its own: measured, it landed at 74.68% before the
  §27 suites existed. With the generated round-trip, enum and re-scope passes and
  the hand-written semantics and manifest suites it measures **98.78%**
  (9,070/9,182 lines by the gate's own metric), so the floor is ratcheted to a
  value this job actually computed.

### Fixed

- **A manifest naming a resource never converged.** `Resource` has no description
  property, so reading current state could only ever report an empty one — and
  comparing a manifest's resource description against it marked the resource
  drifted, updated it, and marked it drifted again on the next run. §27.6 rule 6
  requires apply-then-plan to be all-`Unchanged`; drift is now computed only for
  the kinds the server actually stores a description for. Caught by the
  every-kind manifest tests added here.

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Compile and test against C++23 alongside the C++17 floor (#43)

- **C++23 is now a built and tested standard, on both g++ and clang++.** The CI
  matrix gains a standard axis: it was two compilers at one standard, so the compiler
  axis was covered twice and the language axis not at all. It is now g++ and clang++
  at **C++17 and C++23** — four legs. C++20 sits between two green legs.

- **`axiam::kMinCxxStandard` and `axiam::kNewestTestedCxxStandard`**, plus an
  `#error` guard in `<axiam/axiam.hpp>` that refuses a toolchain below the floor at
  the point of inclusion. MSVC is checked through `_MSVC_LANG`, which is the only
  correct way — it reports `199711L` in `__cplusplus` unless `/Zc:__cplusplus` is
  passed, so reading `__cplusplus` alone would reject every MSVC build.

- **`tests/test_version_policy.cpp`** — binds `CMAKE_CXX_STANDARD`, the header
  constants and the CI matrix together. It also asserts the CMake default stays
  *overridable*: a plain `set()` silently ignores `-DCMAKE_CXX_STANDARD=23`, and the
  newest leg would compile C++17 while reporting green.

- **`examples/version_compatibility.cpp`** — reports the standard in use against the
  supported range.

- **A "Supported C++ standards" section in the README.**

### Changed

- **`CMAKE_CXX_STANDARD` is now overridable rather than hardcoded.** It was
  `set(CMAKE_CXX_STANDARD 17)`, which overrides anything passed on the command line;
  it is now guarded by `if(NOT DEFINED ...)`. **The default is unchanged** —
  `cmake -S . -B build` with no flags still produces exactly the C++17 build it
  always did. The configure step also prints the standard in effect.

  Documented alongside: a C++23 build does not report the same `__cplusplus` on both
  compilers — g++ 13 reports the pre-ratification `202100L` for `-std=c++23`, clang
  18 reports `202302L`. Comparisons are lower bounds, and "C++23 or later" is
  spelled `__cplusplus > 202002L`.

### Fixed

- **A `u8""` literal assigned to a `std::string` made the SDK's test suite fail to
  compile at C++20 and later.** `tests/test_opaque_binding.cpp` held
  `const std::string accented = u8"pàsswörd-ünïcøde";`, which is fine in C++17 and a
  **hard error from C++20**, where `u8""` is `const char8_t[]` and does not convert
  to `std::string`. Both g++ and clang rejected it.

  Fixed with `reinterpret_cast<const char *>` rather than by dropping the `u8`
  prefix, which preserves the explicit UTF-8 encoding guarantee — a plain literal
  would instead depend on the compiler's execution character set, which is not UTF-8
  everywhere (MSVC without `/utf-8`). Under C++17 the cast is a no-op.

  Found by the new C++23 CI leg, on its first run.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Fall back to /auth/login when a KE2 fails under opaque_mode optional

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md 1.29 and openapi.json 1.0.0-alpha40

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Name the conformance sections individually
- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- The §22 reactor protocol core over a caller-supplied transport
- WebAuthn (§24), account lifecycle (§25) and PAR (§26)

### Changed

- Re-vendor CONTRACT.md at 1.28
- Keep the reactor sample's plaintext demo scan-safe

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807)

- **The §22 reactor protocol core, over a caller-supplied transport (CONTRACT
  §22, §22.11).** `include/axiam/reactor.hpp`, `src/reactor.cpp`: §22.1–§22.8 and
  §22.14 in full — the §8 v2 verification set on the event (key version, MAC,
  two-sided freshness, nonce), the canonical serialization and HMAC in both
  directions, the §22.5 registry and its namespace-prefix allow-lists, §22.8's
  strictest-wins default, `reactor_serve`, and the `ReactorRouter` binder.
  Promoted from what used to be a hand-rolled sample: contract 1.28 found the
  earlier deferral cut one notch too wide, because the part that genuinely needed
  a vendored dependency was the *connection* and the runtime around it needed
  none.

- `axiam::amqps_endpoint` — §8b rules 1–5 as a **public, tested function** rather
  than a doc comment (§22.11 rule 3). It refuses every scheme but `amqps://`
  including `amqp://`, with **no loopback exception** (§8b rule 8); requires a
  client certificate and its key together; carries a custom CA bundle for a
  privately-issued broker certificate; and offers no verification-skip parameter
  under any name and no way to express a plaintext fallback.

- `tests/test_reactor.cpp` (44), run against the committed §22.13 reference
  vectors — generated by the server's own sign path, so a byte out of place in
  the canonical form is caught against a number the server computed rather than
  against this implementation's own opinion.

- **WebAuthn / passkeys (CONTRACT §24).** `include/axiam/webauthn.hpp`,
  `src/webauthn.cpp`: the six relying-party wire operations
  (`webauthn_register_start` / `_finish`, `_authenticate_start` / `_finish`,
  `_discoverable_start` / `_finish`) plus §24.6a's JSON bridge —
  `WebauthnChallenge::request_json()` hands out the challenge in the exact form
  the platform authenticator APIs take, and every `*_finish` accepts the
  platform's response JSON back as a string, byte for byte. §24.6b's linked-API
  ceremony helper is deliberately absent: a C++ program has no authenticator on
  these targets, and rule 2 forbids emulating one in software.

- §24.6b rule 5's failure classification, which is required of every SDK claiming
  §24 whether or not it ships a ceremony helper: `axiam::webauthn_classify()` and
  `axiam::webauthn_failure_message()`. The classifier never fails — an
  unrecognised name, including an empty one, is `WebauthnFailure::kUnknown`.

- **Account lifecycle and MFA enrolment (CONTRACT §25).**
  `include/axiam/account.hpp`, `src/account.cpp`: nine operations — voluntary
  enrolment (`mfa_enroll` / `mfa_confirm`), forced enrolment
  (`mfa_setup_enroll` / `mfa_setup_confirm`), email verification
  (`verify_email`, `resend_verification`) and the password-reset triple
  (`request_password_reset`, `password_reset_context`, `confirm_password_reset`).
  Six of the nine are unauthenticated by design.

- **Pushed Authorization Requests, RFC 9126 (CONTRACT §26).** `Client::oidc_par`
  and `PushedAuthorizationRequest`. `OidcConfiguration` gained
  `pushed_authorization_request_endpoint`; when the discovery document does not
  advertise it the call throws `AuthError` client-side with no wire request,
  rather than synthesising `/oauth2/par` from the issuer.

- `examples/webauthn_passkeys.cpp`, `examples/account_lifecycle.cpp` and
  `examples/par_login.cpp`; `tests/test_webauthn.cpp` (31),
  `tests/test_account.cpp` (29) and `tests/test_oidc_par.cpp` (22).

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#36)

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **`login_opaque()` falls back to `login()` when the tenant reports
  `opaque_mode: optional` and the envelope does not open (CONTRACT §23.4 rule 7,
  contract 1.29).** `login/start` now returns a `mode` field, and that field —
  and nothing else — decides what a failed `KE2` does next: under `optional` the
  same username and password are retried once over `POST /api/v1/auth/login` and
  the caller gets that call's outcome, its success on success and its error on
  failure; under `required`, against a server that reports no `mode` at all, and
  for any value that is not exactly `optional`, the failure stays an `AuthError`
  and no plaintext password leaves the process. `KE3` still never reaches
  `login/finish` on any of those paths, and the `404` "this tenant has OPAQUE
  disabled" mapping is untouched. Without the `optional` branch, enabling that
  mode would lock out every user of a tenant: every account has no registration
  record the moment an operator turns OPAQUE on and acquires one only as it next
  sets a password, so a failed exchange there is the ordinary case rather than an
  error. `mode` is **not** downgrade protection and is not documented as such — a
  hostile server wanting the plaintext could answer `404` and get the fallback
  whatever it claims; `required` closes that server-side. `tests/test_opaque_login.cpp`
  gains seven cases covering both `optional` outcomes, `required`, an absent
  `mode`, an unrecognised one, and the two failures that are *not* rule 7's (a
  `404` and a refused key-stretching function) staying non-fallback.

- Re-vendor `CONTRACT.md` at **1.29** and `openapi.json` at **1.0.0-alpha40**,
  matching the server. The one normative change is §23.4 rule 7 and the `mode`
  field §23.5 adds to the `login/start` response, above.

- README documents the fallback where it previously said "do not retry it over
  `login()`" without qualification — true under `required`, and the advice that
  locks out a migrating tenant under `optional`.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement names its sections individually.** `§16–§19` and
  `§24–§26` were ranges where the contract asks for individual naming, since a
  widened range silently turns a true statement into a different claim. §16 and
  §18 are now absent rather than folded in — the contract makes them MUST-level
  and says they are not named — with a note saying so, so their absence does not
  read as a narrowing.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `LoginResult` gained `mfa_setup_required` and `setup_token` (§25.2 rule 1): a
  `403` carrying `mfa_setup_required` now fills them instead of throwing a
  generic `AuthzError` with the body discarded. **Additive**, because this type
  is a flags struct rather than a discriminated union — an existing caller that
  checks `mfa_required` and otherwise assumes success still compiles.

- `Client::login` routes through `send_raw` rather than `execute` so that body is
  readable; every other status still goes through the same §2 mapping.

- The WebAuthn challenge is lifted out of the response body as **raw text**
  rather than as a `json` node. `nlohmann::json` stores object members in a
  `std::map`, so a parse-then-dump round trip comes back sorted — the server's
  member order gone, numbers through a double — and what the caller hands the
  authenticator would no longer be what the server sent (§24.0). The
  authenticator's response travels the same way, spliced into the request body as
  text.

- Both halves of an MFA enrolment are `Sensitive<std::string>` (§25.3). The
  `otpauth://` URI *contains* the secret, so wrapping `secret_base32` and leaving
  the URI a plain string would wrap nothing — the URI is the field that actually
  gets logged, because it is the one a caller passes to a QR renderer.

- `examples/reactor/` is no longer a hand-rolled reimplementation. It drives the
  library's runtime over a transport skeleton and calls `amqps_endpoint` before
  anything opens a socket, which is what §8b rule 7's second clause asks an
  example to show.

- Re-vendored `CONTRACT.md` at 1.28 and `openapi.json`.

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so `src/opaque.cpp` is a `dlopen`/`dlsym` binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam-opaque release page. It is
  resolved at RUN time, so a consumer who never uses OPAQUE needs nothing extra
  at build time and `opaque_available()` can honestly answer `false`. Put the
  library on the loader path or point `AXIAM_OPAQUE_LIBRARY` at it.

- **Your OpenSSL version no longer decides which tenants work.** Argon2id
  arrives as an `EVP_KDF` only in OpenSSL 3.2, so the SRP path had to refuse a
  default-configured (`argon2id`) tenant on anything older — operators either
  upgraded OpenSSL or weakened the tenant to `pbkdf2_sha256`. Key stretching now
  happens inside the native library, so OpenSSL 1.1.1 serves every tenant and
  `srp::argon2_available()` has no successor.

- `opaque_enrollment()` performs I/O — one `register/start` round trip — where
  `srp_enrollment()` was pure. OPAQUE's envelope is sealed under the server's
  oblivious PRF, so there is no offline computation that produces a valid
  record. It also loses the `identity`, `group` and `params` arguments: a record
  binds to a credential identifier the server chooses, so passing an email where
  a username was wanted can no longer produce an unusable credential, **renaming
  a user no longer invalidates it**, and the costs are the server's.

- Every cost in `OpaqueKsfParams` is a `std::optional<unsigned>` rather than a
  zero-defaulted `unsigned`: a field that does not apply to the named function
  is absent on the wire, not zero (§23.4 rule 5).

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- **BREAKING** — SRP-6a. `Client::login_srp`, `Client::srp_enrollment`,
  `Client::srp_available`, `include/axiam/srp.hpp`, `src/srp.cpp` and
  `srp-test-vectors.json` are all gone. AXIAM's server-side SRP endpoints are
  removed in the same release, so keeping the client would leave a method that
  only ever returns 404.

### Added (§23, earlier in this cycle)

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `Client::login_opaque`
  and `Client::opaque_enrollment`, plus `Client::opaque_available` for choosing
  the password path up front. `login_opaque` returns the same `LoginResult` as
  `login`, MFA branch included.

- `include/axiam/opaque.hpp`, `src/opaque.cpp`, `examples/opaque_login.cpp`,
  `tests/test_opaque_binding.cpp` and `tests/test_opaque_login.cpp`.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#34)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#33)

## [1.0.0-alpha27] - 2026-08-17

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor CONTRACT.md 1.22 and openapi.json from the server repo
- Ratchet the C++ line-coverage floor 95 -> 96
- Cover the §12 refusal paths and the sender-constrained authenticator

## [1.0.0-alpha25] - 2026-08-16

### Added

- Subject_token_type is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §12, §12.7, §14 and §15 — the ported deferral (contract 1.11) (#20)
- §20.3 — emit a UMA challenge from the §11 guard (#19)
- §20 UMA 2.0 — Protection API and ticket grant (#18)
- §16 retry, §17 decision memo, §18 close(), §19 telemetry (D5)
- §11 rule 9 decision reason codes; contract 1.7 re-sync (D6) (#15)
- **A NON-NORMATIVE §22 reactor sample — `examples/reactor/` (CONTRACT.md
  §22.11).** §22.11 plans exactly this sample for the C++ SDK and is explicit
  about its standing: "It is an example, not a contract surface: this section
  governs, and the sample conforms to it or is wrong."

  **This SDK still ships no reactor runtime.** Nothing was added under
  `include/axiam/` or `src/`, nothing new is installed, and the conformance
  statement is untouched — §22.11's MUST NOT forbids claiming §22 while shipping
  no runtime. What the sample is, is the worked form of what §22.11 says still
  binds an integrator: the §8 v2 verification set on the event (key version, then
  MAC, then two-sided freshness, then the nonce seen-set — in that order, before
  the payload is decoded), the signed reply shape with its omission rules —
  including that `hmac_signature` serializes as **`null`** inside a reactor body
  rather than being omitted as it is in §8's own two message types — the §22.5
  namespace-prefix allow-lists, §22.8's strictest-wins failure-policy
  composition, and §22.7's hot-path exclusion.

  So "conforms to it or is wrong" is checkable rather than aspirational, the
  program runs the committed **§22.13 reference vectors** (vendored from the
  server's own sign path) in both directions and exits non-zero if a byte
  differs. It needs no broker and no network. The AMQP client stays an abstract
  seam with no declare or bind method (§22.1), because that missing client is the
  whole reason §22.11 defers the runtime.

  Built behind the existing `AXIAM_BUILD_EXAMPLES` option, like every other
  example here.
- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `axiam::verify_certificate_binding(claims_json, presented_thumbprint)` — the rule.
    Returns `bool` and never throws, so every failure path is a rejection.
  - `axiam::certificate_thumbprint_s256(der)` — RFC 8705 §3.1 `x5t#S256`: base64url,
    **unpadded**, SHA-256 over the DER certificate.
  - `TokenAuthenticator::authenticate_sender_constrained(token, presented_thumbprint)` —
    the entry point for a resource server that accepts bound tokens.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `authenticate()` deliberately does **not** apply rule 9: it has no transport to ask for
  a peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `token_exchange()` can now exchange a token minted
  by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped to
  what the resolved AXIAM user may actually do. No new operation: the same call, plus
  `TokenExchangeParams::subject_token_type` and the new `kJwtTokenType` constant alongside
  `kAccessTokenType`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and a
  wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. `std::nullopt` still sends `…:access_token`, so every existing caller is
  unaffected; a JWT-shaped subject token does **not** change what is sent, which is asserted by a
  test.

  The new member sits second in `TokenExchangeParams`, next to the `subject_token` it describes
  and matching the other SDKs. Every call site here assigns members by name rather than
  brace-initialising positionally, so nothing needed adjusting.

  Also asserted: an `actor_token` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as a
  different type; the one normative description — `the subject token's issuer is not configured
  for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your token* — reaches
  `error_description()` intact; and nothing re-exchanges an exchanged token, which both server
  paths refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.11 → 1.12 plus
  §15.7), which also brings contract 1.12's `/oauth2/*` error rows dispatching on the `error`
  field at any status, and the `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§12 OIDC relying party, §12.7 logout, §14 device grant, §15 token exchange —
  the contract-1.11 port.** These four were deferred in this SDK through contract
  1.10; [§12.6](CONTRACT.md) reverses that and they ship together, in the new
  `axiam/oidc.hpp`: `oidc_discover/begin/exchange/refresh`,
  `login_client_credentials`, `introspect`, `revoke`, `sso_start/complete`;
  `logout_url` and `verify_logout_token`; `device_authorize/poll/login`;
  `token_exchange`.

  The deferral reasoned from persona — a device- and IoT-oriented SDK with no
  natural home for a browser redirect — which covers `oidc_begin` and
  `oidc_exchange` and none of the other seven. §14 exists *because* a device
  cannot show a browser, and §20 had already given this SDK a `/oauth2/token`
  call, so it was speaking OAuth2 at the token endpoint without §12's discovery
  cache or ID-token validation. The port removes a divergence rather than adding
  one.

  What the surface deliberately does not do: it stores no `state`, `nonce` or
  `code_verifier` (§12.3 rule 1 — the caller keeps them, and the `redirect_uri`
  too); it has no way to skip ID-token validation, and §12.4 rule 7's
  all-or-nothing discard means a bad `id_token` takes the access and refresh
  tokens with it; it adopts no token as the client's own credential; and it does
  not retry a grant whose credential is single-use (§16.2).

- **`OidcValidationError`**, carrying the §12.3 rule 3 closed seven-value
  vocabulary via `reason()`. A SIBLING of `OAuthProtocolError` rather than a
  subtype: the two carry different vocabularies from different clauses, and
  §14.2's terminal `expired_token` is nearly a homograph of §12.4 rule 5's
  `token_expired`. Distinct types make "which vocabulary am I catching?"
  unavoidable.

- **`JwksVerifier::verify_with_reason()`** — the same signature check, plus the
  code naming which part of it failed. `verify_signature_only_unchecked()` is now
  a thin wrapper over it, so the §10 authenticator and the §12 relying party
  cannot drift on what "verified" means.

- **Builder:** `oidc_client_id`, `oidc_client_secret`, `oidc_discovery_ttl`
  (raised to the 5-minute floor), `oidc_clock_skew` (clamped down to 60 s, never
  up).

- **Examples:** `oidc_login.cpp`, `device_login.cpp`, `token_exchange.cpp`.

- **§20.3 challenge emission from the §11 guard.** A `require_access` overload taking a
  `UmaChallenger` (realm, `as_uri`, PAT); on a denial it mints a permission ticket for the
  action that was refused and throws `AuthzChallengeError` carrying the formatted
  `WWW-Authenticate: UMA` value.

  `AuthzChallengeError` **derives from `AuthzError`**, so an adapter that knows nothing about
  UMA catches what it always caught and returns the same 403 — the addition can never turn a
  denial into a different outcome. The challenge is deliberately absent from `what()`: the
  value carries a live ticket (§20.6), and `what()` is what ends up in a log line.

  The overload is **opt-in** because emitting a challenge means minting a credential: a guard
  that did it by default would turn every unauthorized request into a Protection API call,
  which is a denial-of-service amplifier pointed at your own authorization server. An allow
  mints nothing, and neither does an unauthenticated request. And a **minting failure is not an
  escalation** — the original denial is rethrown intact rather than the Protection API's own
  error escaping as a 503. Both are asserted by counting Protection API calls.

  Paired with the new `examples/uma_resource_server.cpp` and `examples/uma_client.cpp`, which
  run both halves — including the trust decision §20.3 keeps in the caller's hands rather than
  auto-exchanging against whatever host a 403 named.

- **UMA 2.0 — Protection API and ticket grant (CONTRACT §20).** New
  `include/axiam/uma.hpp` plus eight methods on `Client`: `uma_discover`,
  `uma_register_resource`, `uma_read_resource`, `uma_update_resource`,
  `uma_delete_resource`, `uma_list_resources`, `uma_request_ticket` and
  `uma_exchange_ticket`, with the two free challenge helpers `uma_parse_challenge` /
  `uma_challenge_header`. New types `UmaConfiguration`, `UmaResourceSet`,
  `UmaRequestedPermission`, `UmaRptPermission`, `RequestingPartyToken`,
  `UmaChallenge`, `UmaClientCredentials`, `UmaExchangeTicketParams` and
  `OAuthProtocolError`.

  **This ships while §12 does not, and that is not an inconsistency.** §12.7, §14
  and §15 stay deferred because each needs an OIDC stack this SDK does not have.
  §20 does not: UMA carries its own discovery document, the Protection API is
  ordinary bearer-authenticated REST, and the ticket grant returns an opaque RPT
  with nothing to validate.

  The load-bearing rules, all asserted in `tests/test_uma.cpp`:

  - **`uma_exchange_ticket` is never retried** — not on `5xx`, not on a transport
    failure, not on `invalid_grant`. This is the one documented exception to §16,
    and a security rule rather than a performance one: the ticket is consumed
    *before* the exchange is evaluated, so a retry is a second redemption — the
    concurrency case whose measured residual `ilpanich/axiam#302` records. The
    grant never enters `execute_retrying()`'s budget.
  - **`uma_parse_challenge` performs no exchange.** The `as_uri` names an
    authorization server the caller has not chosen to trust.
  - **The RPT is never adopted**, and `RequestingPartyToken` has no refresh-token
    member — asserted with a `sizeof` check, so a fourth member cannot be added
    without the test noticing.
  - **`uma_update_resource` replaces the scope list rather than merging it** — no
    read-modify-write, so omitting a scope removes it.
  - **An empty PAT, ticket, `claim_token` or client secret, or a slug-only
    tenant, throws before any wire call**, so a request that could not have
    succeeded never spends a ticket.

- **`OAuthProtocolError`, deriving from `AuthError`.** §20.4 requires dispatching
  on the body's `error` field rather than the HTTP status — `access_denied`
  answers `403` on the ticket grant where RFC 8628's answers `400` — so the code
  has to reach the caller. Deriving from `AuthError` is how the contract models
  it: the §2 taxonomy keeps its three top-level types, and a caller that only
  knows about `AuthError` still catches this. `what()` carries the code and never
  the server's free text, since a failed exchange is exactly when a description
  echoing the ticket would land in a log; `error_description()` surfaces that text
  separately for a caller who opts in.

- **Bounded read-only retry (CONTRACT §16).** `check_access`, `can`, `batch_check`
  and the JWKS fetch now retry a transient failure: 3 attempts total, 200 ms base,
  5 s cap, **full jitter** over `[0, backoff]`, and `Retry-After` honored as a
  **floor** — it can lengthen a wait, never shorten one, so a `Retry-After: 0`
  cannot defeat the backoff. On by default; `Builder::retry_enabled(false)` gives
  exactly one attempt for a caller who owns their own retry layer. The attempt
  cap, base and delay cap are deliberately **not** settable: §16.1 permits
  lowering or disabling, never raising, and a caller who can raise them turns one
  client into the herd a backoff exists to prevent.

  Eligibility is "changes no server state", **not** "is a `GET`". The
  authorization check is a `POST` with a body and is the operation this policy
  exists for; `login`, `verify_mfa`, `logout`, `refresh` and
  `authenticate_device` are never retried, both because they change state and
  because their credentials are single-use. The §9 refresh does not reset the §16
  budget — one refresh, one budget, per logical call.

- **Client-side decision memo (CONTRACT §17).** `Builder::decision_memo_ttl`
  enables a bounded, TTL-clamped cache of authorization decisions. **Disabled by
  default**, and zero means disabled rather than "cache for zero milliseconds". A
  TTL above 5 s is clamped rather than rejected, allows and denies are cached
  identically, `reason_code` comes back with the decision, failures are never
  cached, and any credential change clears it.

  **Read-your-own-writes is not guaranteed.** The staleness bound is the TTL in
  both directions — a grant just *added* can still read as denied for up to the
  TTL — which is the direction that surprises people, and it breaks silently.

- **Deterministic shutdown (CONTRACT §18).** `Client::close()` releases the
  transport and its connection pool, clears the cookie jar, the CSRF token and the
  memo, and is idempotent. It issues **no request**: the server-side session
  deliberately outlives the client object, so a close that logged out would
  silently end every user's session on each deploy. A call on a closed client
  throws `NetworkError` naming the cause rather than silently reconnecting. The
  destructor releases whatever `close()` has not, so a `Client` that simply goes
  out of scope still frees its transport.

- **Telemetry hooks (CONTRACT §19).** `Builder::telemetry_hook` installs a sink for
  `RequestStartEvent`, `RequestEndEvent`, `RetryEvent`, `RefreshEvent` and
  `ConfigClampedEvent`, so metrics can be wired without this library taking a
  dependency on any metrics package. One request pair per **attempt**, so a caller
  can count real wire calls from the events. `TelemetryEvent` is a closed
  `std::variant` — no code outside `telemetry.hpp` can add an alternative — which
  is what makes "no event carries a token" checkable by reading one declaration,
  and it carries the path *template* rather than a URL with ids substituted in. A
  hook that throws is caught and swallowed: telemetry is not permitted to fail an
  authorization check.

- **Decision reason codes (CONTRACT §11 rule 9).** `AccessDecision` gains
  `std::optional<std::string> reason_code`, populated by `check_access`, `can`
  and every element of `batch_check`, with `axiam::ReasonCode::kAllowed`,
  `kNoGrant` and `kDeniedByRule` as comparison constants. The two refusals are
  both `allowed == false` but mean opposite things to the user — *ask an admin*
  versus *an admin already decided* — and an application that cannot tell them
  apart sends people to raise tickets that will be refused.

  Deliberately a string and not an `enum class`: §11 rule 9 requires an
  unrecognised code be surfaced verbatim, so a server that adds a fourth code
  must not become a decode failure in every deployed client. A server that omits
  the field (or sends `null`, or a non-string) yields `std::nullopt` — absence,
  not an error — and the allow/deny outcome stays in `allowed` alone. Guard
  behaviour is unchanged: `require_access` still throws `AuthzError` (403) for
  both refusals, which `tests/test_reason_code.cpp` asserts alongside the
  reporting half.

  `ReasonCode` is a struct of `static constexpr` members rather than a
  namespace, so `ReasonCode::kAllowed` still resolves in a scope holding a local
  named `reason_code`.
- **`Client::Builder::max_concurrent_requests(unsigned)`** (default 16) — how
  many requests a client may have in flight. Callers beyond the cap wait for a
  handle rather than opening unbounded connections to the server. Ignored when
  a custom `transport()` is supplied.
- `tests/test_transport_concurrency.cpp`: a loopback server that holds each
  request open long enough for its siblings to arrive, asserting the server
  observes more than one request in flight (structural, so it cannot flake on a
  loaded CI box the way a timing assertion would) and that a client capped at 2
  never exceeds 2.

### Changed

- Build and run the §22.11 reactor example as a conformance gate
- Docs+examples: CONTRACT.md §22.11 — README pointer and the non-normative reactor sample (#28)
- Re-vendor CONTRACT.md 1.19 and openapi.json from main (R5.8) (#27)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#25)
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Make the §9 single-flight tests wait for arrivals, not a clock
- Runnable §16–§19 example for the C++ SDK (F3) (#17)
- Stop the concurrency test's keep-alive server hanging on shutdown
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **README now points at CONTRACT.md §22.11 (the deferred reactor runtime).**
  §22.11 carries a SHOULD that these READMEs point at it "so an integrator finds
  the wire chapter rather than concluding reactors are unavailable" — the
  "Deferred / follow-ups" section listed §8 AMQP and said nothing about §22, which
  is exactly where a reader would draw that wrong conclusion. Documentation only,
  and **no §22 conformance claim**.

- **Re-vendored `CONTRACT.md` (1.17 → 1.19) and `openapi.json` from
  `ilpanich/axiam@main`.** The vendored copies had drifted; both are now
  byte-identical to the upstream artifacts. **No code change** — nothing in
  1.18 or 1.19 binds this SDK's implemented surface.
  - **§22 Reactors — AMQP extension actors (contract 1.18).** A new chapter
    describing external allow/deny/mutate actors on the AMQP bus.
    [§22.11](CONTRACT.md) defers the *runtime helper* (`reactor_serve`) in
    Swift, C and C++ for the same reason [§8](CONTRACT.md) has never listed
    them among the SDKs that speak AMQP: no maintained AMQP client for these
    targets this project is willing to vendor. §22.1–§22.8 remain a wire
    protocol that binds a hand-rolled integrator in full, and the §22.13
    vectors are the conformance surface for one. This SDK ships no reactor
    runtime and is exactly as conformant as it was under 1.17.
  - **SDK-Q10 closed (contract 1.19)** — the gRPC decision gains `reason`
    (field 4) and deprecates `deny_reason`, converging on the REST shape this
    SDK already speaks. This SDK is REST-only, so nothing moves:
    `axiam::AccessDecision` already exposes exactly `allowed` + `reason` +
    `reason_code` and has never carried a `resource_type`, which is the shape
    [§11.2](CONTRACT.md) rule 9's amendment now makes canonical for both
    transports.
  - `openapi.json` picks up the X5.1 server surface (`dpop_bound_access_tokens`,
    `dpop_require_nonce`, `jwks`/`jwks_uri` on client registration,
    `private_key_jwt` as a client-auth method, `CnfClaim.jkt`) and the reactor
    registration health counters (`recent_timeout_count`, `recent_veto_count`).
    No paths added or removed, no schemas added or removed.
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `TokenExchangeParams::subject_token_type` is now required**, and
  its type narrows from `std::optional<std::string>` to `std::string`. It shipped optional,
  defaulting to `kAccessTokenType` when unset — which satisfied §15.7's "never inspect the
  subject token" while leaving the rule it serves unenforced: an optional member with a default
  *is* a default the SDK applies whenever the caller says nothing. §15.1 now makes it required.

  C++ cannot make an aggregate member mandatory, so the demand lands at the call: an empty
  `subject_token_type` throws `AuthError` **client-side, with no wire call**, naming both
  constants. A test asserts zero token calls.

  **Migration** — one line, naming what you were previously getting by silence:

  ```cpp
  axiam::TokenExchangeParams params;
  params.subject_token      = axiam::Sensitive<std::string>(user_token);
  params.subject_token_type = axiam::kAccessTokenType;  // <- add this
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed. For a caller who actually held a refresh token, the old default
  traded the `invalid_request` that names the type for a generic `invalid_grant`.
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` (the server's `/uma2/*` surface).

- **Re-vendored `CONTRACT.md` and `openapi.json`** from `ilpanich/axiam` at
  contract 1.7. Of the sections 1.7 adds, only §11 rule 9 is implemented here;
  §12.7 (logout), §14 (device grant) and §15 (token exchange) all build on a §12
  OIDC relying-party layer this SDK does not have, and are recorded under
  Deferred / follow-ups in the README rather than half-shipped.
- **The JWKS verifier now re-fetches at most once per cooldown window on an
  unknown `kid`** (§12.4 rule 2). It previously re-fetched on EVERY unknown
  `kid`, which is the fetch-amplification vector that rule names: an attacker
  presenting arbitrary `kid` values drove one JWKS fetch per forged token. The
  60-second window keeps key rotation working — "never re-fetch" is equally
  forbidden — while bounding the amplification. This tightens the §10/§11 guard
  path as well as the new §12 one.

- `Client::Impl` moved to the non-installed `src/client_impl.hpp`, unchanged, so
  the §12 translation unit can use the same transport, tenant header and §16
  seams the other operations use. The alternative was a second copy of the
  request plumbing beside the first — exactly the "second, parallel stack" the
  §12.6 deferral warned about.

- `oidc_refresh` is governed by its own §9-conformant single-flight guard, keyed
  on the refresh token's digest. AXIAM rotates refresh tokens, so two threads
  redeeming one concurrently would produce a winner and an `invalid_grant` for a
  token that was good a millisecond earlier. Distinct tokens do not contend, and
  a FAILING flight shares its failure with every waiter — §9 rule 2 says one
  outcome, not one success.

### Fixed

- Refuse both-bound tokens; document the §21.7.3 declining posture (#26)
- Serve concurrent callers in parallel, not one at a time (D2/J6)
- **CONTRACT.md §10.1 rule 9 conjunction fix, and the §21.7.3 declining posture
  documented (contract 1.16).**

  A `cnf` naming **both** a certificate and a DPoP `jkt` was previously accepted
  on the matching certificate alone, ignoring the `jkt` entirely. Two named
  constraints are a **conjunction**, and this SDK declines §21.7.2 proof
  verification — so it can establish one half and must not answer for the whole.
  Such a token is now refused. The old behaviour would let a caller holding the
  certificate but **not** the DPoP key through a door the operator bolted twice.

  Pure `jkt`-bound tokens were already refused and remain so. The README now
  documents the declining posture, completing §21.7.3's three obligations
  (reject, document, test).

  Not a breaking change for certificate-only deployments: a token naming only
  `x5t#S256` behaves exactly as before, and an unbound token is still accepted
  with or without a certificate.
- **The transport now performs requests concurrently (D2).** Benchmark runs 4
  and 5 both measured `check_access` at p50 3.2 ms against p95 280 ms — a tail
  this SDK's own acceptance bar (p95 ≤ 3× p50) rejects, and one the run-4
  connection-lifetime work (`MAXAGE_CONN`, Happy-Eyeballs, TCP keepalive) did
  not move. It was never the wire. `CurlTransport::perform` held a mutex over a
  **single** libcurl easy handle, so a `Client` shared across threads served
  requests strictly one at a time: p50 was the uncontended service time, p95
  was fifteen callers queueing — and because `std::mutex` barges rather than
  queues fairly, the tail was heavy rather than merely 16× the median, which is
  why the shape reproduced identically across runs.

  The transport now keeps a pool of easy handles, one per in-flight request,
  each with its own hot connection. Cookies, DNS and TLS session state are
  shared across them through libcurl's `CURLSH`, so the §4 session semantics
  are preserved exactly — a request served by any handle carries the same
  session. Connections are deliberately *not* shared: a shared connection cache
  would put every handle back behind one lock at acquisition time.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Safe-by-default authenticator, webhook verifier, https-only base URL, keep-alive transport
- **ASan+UBSan and valgrind CI job (§13.4 observation 10 / §12.6.1).** `OBS-4`
  was a signed-integer overflow — undefined behaviour — in **this repository's**
  base64url decoder, on the token-decode path, and it survived three security
  passes because the only CI legs here were gcc/clang builds plus coverage. An
  ordinary build does not report UB, so nothing was ever going to catch it; it
  surfaced only because a sanitizer run was done by hand.

  The new job runs the suite under ASan+UBSan with `-fno-sanitize-recover=all`
  (so a UBSan diagnostic aborts rather than printing and letting the run stay
  green) and then runs it again under valgrind with `--error-exitcode=9
  --leak-check=full`. Verified locally before wiring: 107 test cases / 380
  checks pass under the sanitizers, and valgrind reports no errors or definite
  leaks.
- **Safe-by-default request authenticator (`axiam::TokenAuthenticator`, SEC-074).**
  New header `<axiam/authenticator.hpp>`. It is now the documented §10 entry point for
  turning an inbound credential into an `AxiamUser`: it verifies the Ed25519 signature
  **and** `exp` (with a named `clock_skew`, default 30 s), **and** `nbf` when present,
  **and** that the token's `tenant_id` claim equals the tenant the resource server was
  configured with — the cross-tenant control the org-wide JWKS endpoint makes necessary.
  Optional `iss`/`aud` pinning and a `now` injection seam live on `AuthenticatorOptions`.
  Missing or unparseable `exp`, a malformed `nbf`, and a missing/empty/non-string
  `tenant_id` all fail closed. `guard_authenticator<Request>()` plugs it straight into
  `AxiamGuard`; `try_authenticate()` is the non-throwing twin; `make_authenticator(client, ...)`
  binds one to a client's JWKS verifier.
- **Webhook signature verification (`axiam::webhook::verify`, T-145 / CONTRACT §13).**
  New header `<axiam/webhook.hpp>`. HMAC-SHA256 over `<t>.<raw_body>`, `t=`/`v1=` header
  parsing with forward-compatible handling of unknown keys, constant-time comparison over
  the **decoded** MAC bytes (`CRYPTO_memcmp`, no early return, all candidates evaluated),
  a two-sided freshness window defaulting to 300 s, a `now` injection seam, and a typed
  fail-closed error that never surfaces the expected signature. A header carrying no `v1`
  is a failure, never a pass. `verify_or_throw()` is the exception-based twin.
- CONTRACT.md §13 "Webhook Signature Verification" added to the vendored contract copy.
- Regression tests pinning connection reuse: N sequential requests must open exactly one
  TCP connection, a GET following a POST must keep both the connection and its own verb,
  and a large POST body must not carry `Expect: 100-continue`.

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#13)
- Device (mTLS) tokens now carry aud=axiam:m2m (#12)
- Service accounts can use login_client_credentials (#11)
- Add ASan+UBSan and valgrind gates (§13.4 observation 10 / §12.6.1) (#10)
- **Source-breaking:** `LoginResult::challenge_token` is now `Sensitive<std::string>` rather
  than `std::string` (SEC-076). CONTRACT §7 classes the MFA challenge token as secret
  material, so it now gets the same redaction safety-net as every other secret in this SDK.
  `verify_mfa()` gained a `Sensitive<std::string>` overload, so the common
  `client.verify_mfa(login.challenge_token, code)` call site is unchanged; code that read the
  token as a bare string must go through `axiam::detail::reveal()` or keep it wrapped.
- **Source-breaking:** `JwksVerifier::verify()` is renamed
  `JwksVerifier::verify_signature_only_unchecked()` (SEC-074). The behaviour is unchanged —
  the name and the docs now say what it does. It validates the signature and no claims, so
  it must not be wired into a request guard; use `TokenAuthenticator` instead.
- **Behaviour-breaking:** `AuthenticatorOptions::clock_skew` is now **bounded**
  (CONTRACT §10.1 rule 7). It must lie in `[0, axiam::kMaxClockSkew]` (60 s, the
  value §10.1 recommends); a larger leeway now throws `std::invalid_argument` from
  the `TokenAuthenticator` constructor instead of being honoured. An unbounded
  leeway would let an operator re-open the expiry window indefinitely, defeating
  rule 2. Deployments that set a skew above 60 s must lower it or fix their clock
  synchronisation. The default is unchanged: `axiam::kDefaultClockSkew` (30 s),
  now a named `constexpr` rather than an inline literal, and deliberately stricter
  than the ceiling.

### Fixed

- Bound the verification clock skew and fix base64url UB (§10.1)
- **Plaintext `http://` base URL is rejected at construction (SEC-073, §6).**
  `Client::Builder::build()` previously validated only that `base_url` was non-empty, so a
  misconfigured `http://` base sent login credentials, the httpOnly cookie jar, the CSRF
  token and the tenant header in cleartext with no error — strict TLS never got a chance to
  apply. The scheme is now checked and a non-`https` base throws `std::invalid_argument`,
  with a loopback carve-out for development (`localhost`, `127.0.0.1`, `::1`). Userinfo
  cannot smuggle a loopback host past the check, and lookalike hosts such as
  `localhost.evil.example` are rejected.
- **Signed-integer overflow (UB) in the base64url decoder.** `base64url_decode()`
  accumulated symbols into a never-truncated `int`, so decoding any token part longer
  than a handful of characters overflowed — undefined behaviour on the code path that
  decodes every JWT header, payload and signature. The accumulator is now an explicitly
  masked `std::uint32_t`. Caught by an ASan+UBSan run of the suite (`-fno-sanitize-recover=all`),
  which the suite now passes clean; the same latent overflow in the tests' base64url
  encoder was fixed alongside it.
- **`CURLOPT_CUSTOMREQUEST` leaked across requests on the shared easy handle.** The handle
  is reused for the client's lifetime, and `CURLOPT_CUSTOMREQUEST` is sticky: after any POST
  every subsequent GET went out with the previous POST's verb, silently turning the JWKS
  fetch into `POST /oauth2/jwks`. The method-shaped options are now reset on each request.
- **Bimodal latency tail (I11).** libcurl defaults were periodically discarding the pooled
  connection and making its re-establishment expensive. The transport now pins
  `FORBID_REUSE`/`FRESH_CONNECT` off, disables age-based retirement of a healthy pooled
  connection (`CURLOPT_MAXAGE_CONN`, whose 118 s default forced roughly one reconnect per
  worker every two minutes), caps the dual-stack Happy-Eyeballs fallback stall at 50 ms
  (default 200 ms), widens the DNS cache to 300 s (default 60 s), enables TCP keepalive so a
  silently-dropped idle connection is not discovered by a 200 ms TCP retransmit timeout, and
  raises the connection-cache size. `Expect: 100-continue` is also suppressed — measured
  against libcurl 8.5 its threshold is 1 MiB rather than the widely-cited 1 KiB, so it is not
  the cause of the observed tail, but it still matters for very large batch payloads and for
  consumers linking an older libcurl.

### Conformance

- **CONTRACT §10.1 (minimum local-verification set) — no behavioural change was
  required to the claim checks.** `TokenAuthenticator`, the documented §10 guard
  entry point, already applied all seven rules: the EdDSA `alg` pin runs before
  any key lookup (`src/jwks.cpp`), `exp` is required and both an absent and a
  non-numeric `exp` hard-fail, `nbf` is honoured when present, `tenant_id` is
  required and asserted (with an empty tenant expectation refused at
  construction), and `iss`/`aud` are checked when — and only when — configured.
  The only §10.1 gap was rule 7's bound on the leeway, fixed above. §10.1 also
  cites this SDK's `verify_signature_only_unchecked` as the reference spelling for
  a raw signature-only primitive. The §10.1 negative-test set is now complete: the
  `alg: none` and HS-signed-with-an-EdDSA-`kid` confusion cases were added, along
  with the conditional-`iss`/`aud` fail-closed cases and the skew-ceiling case.
- Vendored `CONTRACT.md` re-synced with §10.1.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6

### Fixed

- Only the owner vacates the single-flight slot; never serve a settled refresh

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Add line-coverage regression gate (floor 95%) (#5)

## [1.0.0-alpha16] - 2026-07-22

### Changed

- Adopt CONTRACT 1.3; defer gRPC get_user_info
- Adopt CONTRACT.md 1.3: the new gRPC-only `get_user_info` operation (CONTRACT §1.1) is
  documented as a deferred follow-up (this SDK ships no gRPC transport in v1) and the
  vendored contract copy is re-synced. Per §1.1 the REST `/oauth2/userinfo` endpoint is not substituted.

### Fixed

- §9 single-flight refresh: two windows could produce a redundant second
  `POST /api/v1/auth/refresh` — fatal against single-use, rotating refresh tokens
  (`invalid_grant`). (1) A waiting caller cleared the in-flight slot on the failure
  path even when it did not own it, so it could wipe a newer leader's live future
  and let the next caller start a concurrent refresh. (2) The slot was only vacated
  after the shared future had already been read, so a caller arriving in that window
  joined an already-settled future and was handed the result of a refresh that had
  completed before it started, instead of refreshing. The coalescing logic now lives
  in `src/refresh_guard.hpp` with generation-tracked ownership (only the owner
  vacates, and only its own generation) and liveness (not mere occupancy) deciding
  whether a caller may join. Failures still reach every contending caller once, with
  no automatic retry (§9.3), and no lock is held across the wire call.

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Changed

- Add C++ examples, README badges, sync CONTRACT §5.1 org context (#3)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- Initial greenfield C++17 SDK (`axiam_cpp`, namespace `axiam`).
- `axiam::Client` with a fluent `Client::builder()` enforcing the §5 tenant
  requirement (slug or id; no default tenant).
- §1 operations: `login`, `verify_mfa`, `refresh`, `logout`, `check_access`,
  `can`, `batch_check`, plus `authenticate_device` (mTLS) and `std::future`-based
  `*_async` twins.
- §2 error taxonomy as an exception hierarchy: `AxiamError` →
  `AuthError` / `AuthzError` / `NetworkError` (with HTTP-status mapping).
- §3 CSRF capture-and-echo; §4 libcurl per-client cookie engine; §5 `X-Tenant-ID`
  on every request.
- §6 strict TLS (verify peer + host always on) with `with_custom_ca`; §6.1 mTLS
  client identity via in-memory libcurl blobs (`with_client_cert`), no temp files.
- §7 `Sensitive<T>` wrapper for token + private-key material (redacts to
  `[SENSITIVE]`; raw access only via a friend accessor).
- §9 single-flight token refresh (`std::mutex` + `std::shared_future<TokenPair>`).
- §10/§11 framework-agnostic guard (`AxiamGuard`) and declarative helpers
  (`require_auth`, `require_role`, `require_access`, `AXIAM_REQUIRE_ACCESS`).
- Ed25519 (EdDSA-only) JWKS verification via OpenSSL, with a 300s key cache.
- Injectable `std::function` HTTP transport seam (libcurl default; in-memory fake
  for tests). Unit + real-libcurl integration tests; logic-layer coverage > 90%.
- Packaging: CMake install/export + package config, CPack `.tar.gz`, in-repo
  vcpkg port, Conan recipe, Doxygen config, and GitHub Actions CI + coverage.

### Changed

- Resolve org_id from access-token claim for the refresh body (D-14) (#2)
- Publish API docs to gh-pages branch
- Drop configure-pages step, mirror C SDK template
- Auto-enable GitHub Pages (enablement: true)
- Add docs publish workflow to GitHub Pages

### Deferred

- gRPC transport and §8 AMQP HMAC consumer (out of scope for v1).
