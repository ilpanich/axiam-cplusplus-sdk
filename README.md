# AXIAM C++ SDK

[![CI](https://github.com/ilpanich/axiam-cplusplus-sdk/actions/workflows/sdk-ci-cpp.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-cplusplus-sdk/actions/workflows/sdk-ci-cpp.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-cplusplus-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-cplusplus-sdk?branch=main)
[![Docs](https://img.shields.io/badge/docs-Doxygen-blue.svg)](https://ilpanich.github.io/axiam-cplusplus-sdk/)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Idiomatic C++17 client for [AXIAM](https://github.com/ilpanich/axiam) (Access
eXtended Identity and Authorization Management) — authentication, authorization
checks, JWKS verification, and framework-agnostic route guards.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

**This SDK conforms to CONTRACT.md §1–§7, §9–§13, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §34, §36 and §37 at contract 1.77 (§34.21), with §32.7 and §33.2 signed (including §6.1 mTLS and its §6.1 rules 6–10 `authenticate_device()` (token adoption, the certificate-bound `cnf` note, and the reachability gate), §5.2 rule 1's acting-tenant helper (`with_acting_tenant` / `acting_tenant`), §12.7 logout, the §11 rule 9 decision reason codes, the §23 OPAQUE login path — which binds `libaxiam_opaque_ffi` at run time, see below — §24's eight wire operations with §24.6a's JSON bridge, but not §24.6b's ceremony helper, which has no authenticator to link on these targets — §27.6.1's manifest additions (resource `metadata`, the two-shape role binding, `service_accounts`) at the flat-entity tier this SDK ships (see [Declarative manifests](#declarative-manifests-§27-6§27-7) — no `users`, no `scopes`, no role → permission grants) and §27.6.2's `network` namespace — and §28's REST surface: `serve_protected_resource_metadata` is not a function here, per §28.3's C++ carve-out, and §28.5 rule 8's gRPC/AMQP challenge form does not apply, since this SDK's guard covers neither transport). §1.1.1's `validate_token` / `introspect_token` and §10.3's sender-constrained gRPC reads are declined, per §1.1.1 rule 7: this SDK ships no gRPC transport at all (§8 is also out of scope, unchanged from before 1.51), so both are documented deferrals rather than a REST substitution.**

Manifest pruning: not offered in any namespace (§27.10) — a manifest's `apply` never deletes, so a
resource omitted from it is left alone, `network` included.

Contract 1.53–1.58 ships here **without a carve-out**: [§28.12](#2812-rfc-7592-client-configuration)'s RFC 7592 client configuration; the four management namespaces [`saml` (§29), `directory` (§30), `scim_targets` (§31) and `ssf` (§32)](#directory-saml-ssf-and-scim-targets-29--32); the [SSF receiver helper (§32.7)](#ssf-receiver-327) and [CIBA (§33)](#ciba-33) — both MAY for C++ — including the signed request form under all three algorithms (PS256, ES256, EdDSA) over the OpenSSL this SDK already links; and §21.3.1's seventh `mtls_endpoint_aliases` member. The management surface is **218 operations across 30 namespaces** (216 before contract 1.77, 207 across 29 before 1.76).

Contract 1.59 (§34, the cross-SDK review of those ports) changes no wire shape; this SDK
implements its clarifications and follow-up F-59-11: `ssf.poll` never keeps a `jti` it does
not return (§34.2 P1 — what it could not judge is listed in `unjudged`), a failed JWKS fetch
waits out the minute (P6), a `5xx` on `ciba_poll` is transient whatever its body (P8), a value
this SDK does not know is refused locally rather than sent as `""` and SSF event types are
strings (P12.2), the RFC 7592 update sends only what the read carried (P12.4), the four
replacement inputs cannot be built without their required members, `Sensitive<T>::expose()`
is the public accessor (§7 rule 3), and management reads follow §16 (`408`, `429`,
`Retry-After`).

Contract 1.66 (§34.10) adds no operation and changes no API. A federated sign-in is bound to the client
that started it (§12.1 rule 12b): `sso_start` and `sso_start_oauth2` (and the server's SAML start) answer with an
`axiam_fed_bind` browser-binding cookie, and `sso_complete`, `sso_complete_oauth2` and
`sso_complete_handoff` are refused `401` without it. This SDK's §4 jar carries it with no change; start and
complete one sign-in on the **same** `Client`. The optional `reauthenticate` input (§12.1 rule 12c) is not
exposed.

Contract 1.65 (§34.9, the AXIAM 1.2.0 platform release) adds **native sign-in with a provider ID token**
(§37: `Client::login_with_provider_id_token` and `native_nonce()`, see
[Native sign-in](#native-sign-in-with-a-provider-id-token-37)), the optional **`idp_hint`** of
`oidc_begin` and `oidc_par` (§12.1, §26.2 rule 8), and regenerated management members
(`default_idp`, `refresh_reuse_response`, `native_login`, ...). A replayed refresh token now ends the
session server-side by default (§9): `invalid_grant` on `oidc_refresh` means the session is over and is
never retried. The rest of 1.65 is informative.

**Server floor:** federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`,
`update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
`FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older server fails to
decode. `oidc_par` also pushes the `axiam_idp_hint` its begin URL carries when its own `idp_hint` argument is
unset (the argument wins when both are set; §26.2 rule 8). The shared library's ABI version was 5
(`libaxiam_cpp.so.5`) from 1.2.2 to 1.3.x, and is 6 from 1.4.0; see the CHANGELOG.

Contracts 1.67, 1.68 and 1.69 (§34.11, §34.12, §34.13) are the **1.4.0** release: it takes §10.1 rules 10–12 (N14, described under [Authenticating a request](#authenticating-a-request-§10) below),
regenerates the §27 management surface (`AuditLogEntry.organization_id`, so the ABI is 6) and implements §11.2 rule 11 in full:
`require_role` reads only a well-formed `roles` claim (a JSON array of strings; `["admin", 7]` is refused), `AxiamUser` keeps an
absent claim distinct from `[]` (`roles_claim_present`), and `require_scope` reads only `scope` (see [Declarative helpers](#declarative-helpers-§11)).
`AxiamUser` gained `roles_claim_present` and `scope`, which changes its layout; this is inside the ABI-6 bump, not a further one.
`Client::verify_logout_token` selects the key by the token's `kid` (§12.7.3 rule 1, contract 1.69): a logout token with no `kid` is
refused as `unknown_kid`, so a token from a server older than 1.69 (which signed it with none) is refused; §10.1 rules 10 and 11 stay off
the logout-token and ID-token paths.

Contract 1.70 (§6.2, post-quantum key exchange) is implemented for the one TLS transport this SDK ships,
REST: the bundled libcurl transport offers the hybrid group `X25519MLKEM768` **first** (then, per contract 1.75,
the two NIST hybrids, then X25519, P-256 and P-384) wherever the loaded libcurl runs on OpenSSL 3.5 or later, never requires it, touches no process-global
TLS state, and reports what it does through `axiam::post_quantum_kex_available()` /
`Client::post_quantum_kex_available()` (`{ rest }`) and `Client::negotiated_key_exchange_group()`. There is no
gRPC or AMQP transport to configure. Floors and behaviour below them: see
[Post-quantum key exchange](#post-quantum-key-exchange-contract-170-§62).

Contract 1.77 (§34.21; AXIAM 1.10.0), each with its tests over the shared `conformance-vectors.json`:

- `https` only, with a loopback exception, and what a custom CA does: [TLS & mTLS](#tls--mtls-§6--§61). A
  `Transport` you supply replaces libcurl, so **you answer** for host verification, certificate checking
  and the TLS 1.3 floor.
- `ES384` (P-384) is accepted beside `EdDSA`; the published key decides which, never the token header.
- Reactor events are verified over the received bytes and bounded ([§22](#22--reactors--the-protocol-core-over-your-own-transport)).
- The revocation feed is polled in the background, one request at a time, by the transport (and so the
  CA) it was built with.
- [`SecondFactorRequired`](#the-second-factor-contract-177), `factor_proof`, `step_up_token` and
  `webauthn_step_up_start()`. This SDK ships no §38 provider-link operations.
- `require_access` takes a UUID resource id, management path ids are UUIDs, and `batch_check` refuses more
  than 100 checks instead of splitting them.
- **There are no type-level guards**: C++ has no construct this SDK could hang one on, so §11.2 rule 14 does
  not apply. Each handler calls `require_access` itself; a handler that does not is not protected.
- `introspect` reports `cnf`, `aud` and `permissions`. A token with `cnf` is not a bearer token.
- A link for a password reset or an address confirmation is `…?tenant_id=<uuid>#token=<token>`. This SDK
  parses no links: a page of your own reads `token` from the **fragment** first, then from the query (older
  servers), and removes both from the address bar.
- An account that signs in against a directory sends its **directory password** wherever an operation asks
  for `current_password`.
- DPoP proof algorithms and manifest grant drift do not apply: this SDK verifies no DPoP proofs and its
  manifest has no grants. Nothing here can cancel a sign-in.

`SecondFactorRequired`, `callback_config_id` and `iss` need **AXIAM 1.10.0 or later** to have an effect.

Contract 1.76 (§34.20; AXIAM 1.9.0): the new operations (`email_templates()`, eight, and
`privacy().get_oidc_consent_client()`) and the new optional members need **AXIAM 1.9.0 or later**.
A device-login token is dropped when this client rotates that account's secret (§12.1). A management
path value, UMA resource id or SSF stream id of `""`, `"."` or `".."` throws `std::invalid_argument`
before anything is sent. `SetEmailTemplateRequest` cannot be built without its three texts. Nothing
here can cancel a manifest `apply`, so the §27.6.1 cancellation rule has nothing to do.

Contract 1.74 (§34.18, security audit 2026-12-16 remediation) is implemented for what this SDK ships: (a) the optional
`current_password` step-up (`Sensitive<std::string>`, §5.2 rule 4) on `users.update`, `users.delete_mfa_method`,
`users.reset_mfa`, `mfa_confirm()` and `webauthn_register_finish()`, sent only when given and never re-sent after a
`401`; (b) the account-lock-report operations and models; (d) `users.list_roles` returning `UserRoleAssignment`
(`source`, `group_id`, `group_name`); (e) `federation.oidc_authorize` / `oidc_callback` with `current_password`, `state`
and `external_account`; and `users.invite_provider_link`. The regenerated surface is **207 operations across 29
namespaces**. §38 posture row: **C++ | not bound | not bound | MUST (invitation) — implemented**; the browser and native
self-service link flows are not bound here, so an application starts a link from another client.

Contract 1.73 (§6.3, TLS 1.3 minimum) is implemented for the same transport: every libcurl handle the SDK
creates refuses anything below TLS 1.3, per handle and with no opt-out; see
[TLS 1.3 minimum](#tls-13-minimum-contract-173-§63).

Contract 1.71 (§34.15, ECDSA P-384 and P-521 keys) is implemented in full: (a) the re-vendored spec gives the generated
`KeyAlgorithm` `EcdsaP384` and `EcdsaP521`; (b) `key_algorithm` on `CaCertificate`, `GeneratedCaCertificate`, `Certificate`,
`GeneratedCertificate` and every list of them decodes as an open enum, an unrecognised value reading as
`KeyAlgorithm::Unknown` (whose text is not kept, exactly like `CertificateType`, §27.13 rule 2) rather than failing the response;
(c) request builders take both new values, and a decoded `Unknown` is refused locally with `std::invalid_argument` before any
request (§34.4 R-22); (d) and (e) hold over the libcurl + OpenSSL transport, see [TLS & mTLS](#tls--mtls-§6--§61). The two
enumerators sit ahead of `Unknown`, which renumbers it, so that release took the ABI to 7; it is 10 now (`libaxiam_cpp.so.10`). For a `Server` certificate a
browser will validate, issue `EcdsaP384` (or `Rsa4096`): browsers refuse an Ed25519 certificate and a P-521 TLS leaf.

Contract 1.64 (§34.8) is the **1.1.2** release and ports one rule: a `429 rate_limit_exceeded` on a
device-code poll is waited out, not terminal (§14.2 rule 9) -- `device_login` waits `Retry-After` (a minimum,
capped at the `expires_in` deadline), counts it as one interval, leaves the interval unchanged and polls again;
the single `device_poll` still raises the `OAuthProtocolError`, which now carries `retry_after()`. As amended,
the status decides on the poll: a `5xx` is a `NetworkError` whatever its body (so AXIAM's
`500 {"error":"server_error"}` does not end the grant) and any `429` is the wait, a `429 slow_down` included.
Its other changes are informative. 1.1.2 also closes the 1.63 conformance follow-ups: the manifest `plan` refusal of an
unknown carried open-enum value is a `std::invalid_argument` quoting the value (`NetworkReplyProfile`
keeps `termination_action_wire` and `service_type_wire`), and the cookie-less `/oauth2/*` handle pool is
bounded by `max_concurrent_requests`. See the [CHANGELOG](CHANGELOG.md) for the behaviour notes.

Contract 1.63 (§34.7) is the **1.1.1** release: no `axiam_*` session cookie and no `X-CSRF-Token` on any
`/oauth2/*` request (§6.1 rule 11, §12.1 rule 3), a manifest `plan` that refuses to carry an unknown open-enum
value (§27.6.2 item 4), and `site` carried across `list_segments` pages. This SDK generates no DPoP proofs, so
§21.7.4's key-lifetime sentence has nothing to bind here.

Contract 1.62 (§34.6) is the **1.1.0** release; release 1.0.1 was never tagged, so the 1.61 fields below ship in it too.
In this SDK: the **`network` namespace** (§36) — `client.network()`, twelve operations over segments,
reply profiles and the tenant's `Session-Timeout` cap, every write conditional on the `version` you
read and never retried, a `409`'s `reason_code` on `ConflictError::reason_code()`, and the three `Replace*`
bodies unbuildable without their required members; the decision route FreeRADIUS calls is not SDK
work and has no method. `network` is also a [manifest namespace](#network-segments-and-reply-profiles-36)
(§27.6.2): natural keys, `filter_ids` as a set, a clamped profile judged on the read. The §14 **device
grant authenticates its client**: a client built with `oidc_client_secret()` sends `client_secret` in the
form body at `device_authorize()` and every poll (never `Authorization: Basic`), a public client sends
none, and a `401 invalid_client` is an `OAuthProtocolError`. [`SsfStream::to_input(changes)`](#directory-saml-ssf-and-scim-targets-29--32)
is the change-taking read-modify-write form, and `update_stream` states the three meanings of
`events_requested` at the call. Items (f), (g) and (i) — an assigned `null` is "none", `expected_updated_at`
is the server's own string, the request `user_id` is an untyped string — already held and are pinned by
tests. See the [CHANGELOG](CHANGELOG.md) for the one source-breaking note (`ManifestKind` has three more
enumerators).

Contract 1.61 (§34.5, the 1.0.1 fields) is additive and changes no section list. In this
SDK: `user_id` on `Certificate` and `GeneratedCertificate` (`std::optional<std::string>`;
a UUID, `null` and an absent member from a server before 1.0.1 decode, the last two as
`std::nullopt`, "no account named") and on `CreateCertificateRequest` and
`SignCertificateCsrRequest` (sent as set, the key omitted when unset, never `null`;
§27.11 rule 5); `expected_updated_at` on `SsfStreamInput`, which `SsfStream::to_input()`
fills together with the `events_requested` it read, `{}` as `[]` (§32.2). `CibaPendingList`
(§33.3 rule 16) belongs to the console and no operation of this SDK returns it, so it is
not modelled.

Contract 1.60 (§34.4, the answers to the ports' questions, and §27.15) changes no wire
shape either. This SDK sends every never-retried write on a fresh connection that is not
reused (§34.2 P11); a local refusal of a value you passed is `std::invalid_argument`
(P12.2, B5); SSF event types are sent as the strings you hold (B4); a replay store that
cannot answer is no verdict and is raised as `NetworkError` (B1, P3, P4), and after it the
`poll` batch asks the store nothing more (P1); the SSF key cache expires ten minutes after
the fetch that filled it (P6); a `poll` that leaves SETs unjudged emits `SsfUnjudgedEvent`
(§19.1). On the management surface: `window_minutes` on notification rules, passed through
and never clamped; `allow_sha1_signatures` and `idp_metadata_signing_cert_pem` on the
federation configuration (a response without `allow_sha1_signatures` reads `false`), and
the ten nullable members of `UpdateFederationConfigRequest` are tri-state, so an explicit
`null` clears and an omitted member leaves the stored value (§27.15 note 8);
`expected_updated_at` on `ScimTargetInput`, which `ScimTargetResponse::to_input()` fills
(§31.3 rule 4). The discovery document's four revocation and introspection members are
optional (§21.5), a refresh's `scope` is the response's (§12.1), and the `actor_token` of a
token exchange is this client's own `client_credentials` token (§15.2 rule 9). §35
(certificate revocation lists) is informative and needs nothing from an SDK.

From 1.0.0 the SDK is stable and follows [Semantic Versioning](https://semver.org/): a
breaking change to the public API waits for the next major version. A contract record may add a
member or widen a type with a minor bump (1.1.0 is one: contract 1.61 and 1.62); 1.1.1 and 1.1.2, cut in lockstep with
the AXIAM platform releases, also add members, and the ABI bump below covers them. A removal waits for 2.0.0.

The shared library's `SOVERSION` is its ABI version and moves independently of that SemVer: a
public type that grows (as `ApplyReport`, `PlannedChange`, `ManifestEntity` and `ConflictError`
did in 1.1.0, `PageRequest` in 1.1.1, and `OAuthProtocolError` and `NetworkReplyProfile` in 1.1.2, and the generated management structs of contract 1.65, and `AuditLogEntry` and `JwtVerification` in 1.4.0) bumps it, so
the contract-1.65 release installs `libaxiam_cpp.so.5`, 1.4.0 installs `libaxiam_cpp.so.6`, the contract-1.71 release (which renumbers `KeyAlgorithm::Unknown`) installs `libaxiam_cpp.so.7`, the next one (which grows `AuthenticatorOptions`, `AxiamUser`, `TlsConfig` and `PlannedChange`) installs `libaxiam_cpp.so.8`, the contract-1.76 one (grown management models and `WebauthnCredential`) installs `libaxiam_cpp.so.9`, the contract-1.77 one (grown `ReactorConfig`, `RevocationFeed`, `HttpRequest`, `AuthzError`, `IntrospectionResult` and generated models) installs `libaxiam_cpp.so.10`, and a binary built
against an earlier ABI must be rebuilt rather than loaded against it.

Sections are named individually rather than folded into ranges: widening a
range silently turns a statement that was true when written into a different
claim. **§16 and §18 are absent by that same rule, not by omission** — the
contract makes retry policy and deterministic shutdown MUST-level and says
they are not named, because an SDK is either conformant on them or it is not.
This one is.

> **§22 note, and it matters at integration time:** "conforms to … §22" is the claim; **"ships an AMQP client" is not**. The reactor *protocol* — verification, canonical signing, the registry, the runtime and the §22.14 binder — is in the library. The *transport* is caller-supplied (§22.11): this SDK vendors no AMQP dependency, and you implement `axiam::ReactorTransport` over whichever client you already trust.

> Scope note: this v1 covers the REST surface plus the §22 reactor protocol core.
> **gRPC** — including the gRPC-only `get_user_info` operation (CONTRACT §1.1,
> contract 1.3) — and the **§8 AMQP HMAC consumer** are intentionally out of scope
> for v1 (the cross-language contract does not require AMQP of C++); see
> [Deferred / follow-ups](#deferred--follow-ups). Per §1.1 the REST
> `/oauth2/userinfo` endpoint is not substituted for the gRPC operation.

- Namespace: `axiam` — library target `axiam_cpp` (CMake `axiam::axiam_cpp`).
- Public headers under `include/axiam/`; umbrella header `#include <axiam/axiam.hpp>`.
- Dependencies: **libcurl** (HTTP + strict TLS + mTLS), **OpenSSL** (Ed25519 JWKS
  verification), vendored single-header **nlohmann/json** (`third_party/nlohmann/json.hpp`).
- Version: `1.9.0`.

---

## Supported C++ standards

| | Standard | Why this one |
|---|---|---|
| **Floor** | C++17 | `CMAKE_CXX_STANDARD` in `CMakeLists.txt`, and what every consumer inherits by default. Exposed as `axiam::kMinCxxStandard`. Deliberately not newer — raising it would exclude long-lived-distro toolchains for nothing the SDK needs. |
| **Newest** | C++23 | The newest published standard. Exposed as `axiam::kNewestTestedCxxStandard`. |

C++20 sits between the two.

**The SDK is built at the floor and additionally compiled and tested at C++23**, on
**both g++ and clang++** — four legs in `sdk-ci-cpp.yml`, each with a pinned compiler:

| Leg | Standard | g++ | clang++ | Why this compiler |
|---|---|---|---|---|
| **Floor** | C++17 | 14 (Ubuntu 26.04) | 18 (Ubuntu 24.04) | GCC 14 is the oldest GCC branch upstream still maintains (13 closed with 13.5, September 2026); clang 18 is the Ubuntu 24.04 LTS default. |
| **Newest** | C++23 | 16 (official `gcc:16` image) | 23 (apt.llvm.org, Ubuntu 24.04) | The newest GA release of each: GCC 16.1 and LLVM 23.1. |

These are the toolchains CI proves, not a hard minimum the build enforces: the
only thing `<axiam/axiam.hpp>` refuses is a standard below C++17.

That second axis is not cosmetic, and this repo is the proof: adding it immediately
caught a `u8""` literal assigned to a `std::string` in the test suite. That is
perfectly legal C++17, and a **hard error from C++20**, where such a literal is
`const char8_t[]`. Every consumer building this SDK at C++20 or later hit it, and
nothing in CI ever did. A C++ standard can *remove* things, and the removals land on
exactly the kind of code an SDK writes.

Nothing changes for you if you build at C++17: it is still the default, and
`cmake -S . -B build` with no flags produces exactly the build it always did. To
compile against a newer standard, pass it:

```bash
cmake -S . -B build -DCMAKE_CXX_STANDARD=23
```

`<axiam/axiam.hpp>` refuses a toolchain below the floor with an `#error` at the point
of inclusion — one message naming the problem rather than a cascade of errors that
reads like a broken SDK. MSVC is checked through `_MSVC_LANG`, since it reports
`199711L` in `__cplusplus` unless `/Zc:__cplusplus` is passed.

> **`__cplusplus` is not the same on both compilers for a C++23 build.** g++ 13
> reports the pre-ratification `202100L` for `-std=c++23`; clang 18 reports
> `202302L`. Both are correct C++23 builds. Test `__cplusplus > 202002L` — "past
> C++20" — when what you mean is "C++23 or later", and never compare
> `kNewestTestedCxxStandard` for equality.

See [`examples/version_compatibility.cpp`](./examples/version_compatibility.cpp) for
a runnable check, and `tests/test_version_policy.cpp` for the gate that fails the
build when `CMakeLists.txt`, the header constants and the CI matrix stop agreeing.

## Install

### CMake (FetchContent)

```cmake
include(FetchContent)
FetchContent_Declare(axiam_cpp_sdk
  GIT_REPOSITORY https://github.com/ilpanich/axiam-cplusplus-sdk.git
  GIT_TAG        v1.9.0)
FetchContent_MakeAvailable(axiam_cpp_sdk)

target_link_libraries(my_app PRIVATE axiam::axiam_cpp)
```

Or, against an installed copy:

```cmake
find_package(axiam-cpp-sdk CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE axiam::axiam_cpp)
```

### vcpkg

An in-repo port lives at [`ports/axiam-cpp-sdk`](ports/axiam-cpp-sdk). Point vcpkg
at it with an overlay:

```bash
vcpkg install axiam-cpp-sdk --overlay-ports=./ports
```

### Conan

```bash
conan create . --version=1.9.0
```

The [`conanfile.py`](conanfile.py) requires `libcurl`, `openssl`, and `nlohmann_json`.

---

## Quickstart

```cpp
#include <axiam/axiam.hpp>
#include <iostream>

int main() {
    // §5: a tenant (slug or id) is mandatory — there is no default tenant.
    axiam::Client client = axiam::Client::builder()
        .base_url("https://api.axiam.example")
        .tenant_slug("acme")
        .org_slug("acme")   // §5.1: login/refresh need org context (a tenant slug is unique only within an org)
        .build();

    auto login = client.login("alice@acme.example", "correct horse battery staple");
    if (login.mfa_required) {
        login = client.verify_mfa(login.challenge_token, "123456");
    }

    // §1: check_access / can / batch_check take (action, resource[, scope]).
    axiam::AccessDecision d = client.check_access("read", "resource-uuid");
    std::cout << "allowed=" << std::boolalpha << d.allowed
              << " (" << d.reason_code.value_or("no reason code") << ")\n";

    auto results = client.batch_check({
        {"read",  "res-1", std::nullopt, std::nullopt},
        {"write", "res-2", std::nullopt, std::nullopt},
    });

    client.logout();
}
```

### Errors (§2)

All failures are exceptions rooted at `axiam::AxiamError`:

| Type | HTTP | Meaning |
|------|------|---------|
| `axiam::AuthError`    | 401 | Authentication failure / expired session / failed refresh |
| `axiam::AuthzError`   | 403, 409 | Authenticated but not authorized (carries `action`/`resource_id` when available) |
| `axiam::NetworkError` | 400, 408, 429, 5xx, transport | Transport/protocol failure (carries the underlying `cause()`) |

Token strings never appear in `what()`, logs, or serialized output (§7).

### Authenticating a request (§10)

`axiam::TokenAuthenticator` is **the** entry point for turning an inbound
credential into an `AxiamUser`. It verifies the Ed25519 signature **and** the
claims that make a signature meaningful — `exp` (with a small named clock skew),
`nbf` when present, and that the token's `tenant_id` matches the tenant this
server serves — and fails closed on anything missing or malformed.

```cpp
#include <axiam/authenticator.hpp>

// State the audience this server serves: "axiam:user" for people, "axiam:m2m" for machines.
axiam::AuthenticatorOptions options;
options.expected_audience = "axiam:user";
axiam::TokenAuthenticator auth(client.jwks(), "11111111-2222-3333-4444-555555555555", options);

// Wire it into the framework-agnostic guard: you supply the credential
// extraction, the authenticator supplies the verification.
axiam::AxiamGuard<MyRequest> guard(
    auth.guard_authenticator<MyRequest>([](const MyRequest& r) {
        return axiam::TokenAuthenticator::bearer_from_authorization(r.header("Authorization"));
    }));

axiam::AxiamUser user = guard(request);   // throws axiam::AuthError (401) otherwise
```

This is CONTRACT §10.1's minimum local-verification set: the `alg` pin runs
before any key lookup, `exp` is required (absent *and* non-numeric both
hard-fail), `nbf` is honoured when present, and `tenant_id` is asserted — an
empty tenant expectation is refused at construction rather than silently
disabling the check.

**Rule 9, at this default entry point (contract 1.51).** `authenticate()` has
no transport to ask for a peer certificate, so it checks rule 9 with no
evidence — which is not the same as skipping it. An **unbound** token (no
`cnf` at all — the overwhelming majority of tokens in any deployment that has
not turned on mTLS or DPoP) is unaffected and still verifies normally. A
**bound** token — `cnf.x5t#S256`, exactly what `authenticate_device()` mints
(§6.1 rule 9) — is refused here with `AuthError`, because this entry point can
never prove the caller holds the matching key. **Before contract 1.51 this
was a defect, not a design choice**: `authenticate()` never inspected `cnf` at
all, so a device token lifted off a device (a log line, a flash dump, a
debugger) verified as an ordinary bearer token through every guard built on
it. Fixed as a **breaking** change — see `CHANGELOG.md` — because the fix's
whole point is that some previously-accepted tokens are now refused. A
resource server that legitimately needs to accept bound tokens calls
`authenticate_sender_constrained(token, presented_thumbprint)` instead,
passing the peer certificate's thumbprint from its own TLS layer (never from
a caller-supplied header) — see
[Sender-constrained tokens and DPoP](#sender-constrained-tokens-and-dpop-§101-rule-9-§2173)
below.

**Rules 10–12, the token must be an access token (contract 1.68, N14).** AXIAM signs
its MFA challenge, MFA setup and WebAuthn-state tokens with the access-token key, and
they carry `sub`, `tenant_id`, `iss` and `exp`. `authenticate()` therefore refuses a
token whose JOSE `typ` is present and is not `at+jwt` (ASCII case-insensitive, with or
without `application/`), a token whose claim set contains a `purpose` member (whatever
its value), and a token with no `kid` — there is no "only key in the set" fallback. A
token with no `typ` is not refused by rule 10. A JWKS member without a string `kid` is skipped on every path; rules 10–12 apply only on the
access-token path (`Client::verify_logout_token` and ID-token validation do not apply them). A refusal
under rule 10 or 12 reports `token typ is not at+jwt` or `token has no kid`, not a signature error. **Behaviour
change:** access tokens minted by a pre-1.67 server carry `typ: JWT` and are refused
until the holder refreshes — see `CHANGELOG.md`.

**The audience is required (contract 1.75).** The constructor, and so
`make_authenticator`, throws `std::invalid_argument` when the options name no
audience. `expected_audience` takes one value and `expected_audiences` several
(the token's `aud` must contain at least one). A blank value or a list with a blank
member counts as unset. `accept_any_tenant_audience = true` opts out by name: the
guard then admits an access token minted for **any** audience of this tenant,
another resource server's and a machine's included; every other rule still applies.
It cannot be combined with an audience or with `resource_metadata_url`. No default
is filled in. A client with no authenticator is not affected.

**UMA permission tokens are refused (contract 1.75, rule 14).** A token with a
`permissions` member (whatever its value) is an RPT and is answered `401`. A service
that is itself a UMA resource server sets `accept_permission_tokens = true` (together
with `expected_audience = "axiam:user"`); it then admits well-formed ones, and the
identity carries `AxiamUser::permissions` (`is_permission_token()`). Reaching your
handler proves only that such a token is genuine: read the list, or use the §11
helpers. `require_auth` accepts it, `require_access` needs an unexpired entry for the
resource and action (403 with no check call otherwise, the server's answer when one
covers it), and `require_role` / `require_scope` are always 403.

A guard you write yourself over `AxiamGuard` has no audience of its own: these two
rules bind the `TokenAuthenticator` it wraps, and one that does not use it is outside
them.

The issuer check is **conditional**: unset, the claim is not checked. The clock skew
lives on `axiam::AuthenticatorOptions`; `AuthenticatorOptions::now` is the injection
seam for tests; `try_authenticate()` is the non-throwing twin. The skew is a named, bounded constant: it defaults to
`axiam::kDefaultClockSkew` (30 s) and may not exceed `axiam::kMaxClockSkew`
(60 s), because an unbounded leeway would keep expired tokens usable.

> **Do not** build an `AxiamUser` from
> `JwksVerifier::verify_signature_only_unchecked()`. That is a deliberately
> named expert primitive: it validates the signature and nothing else, so a
> guard fed from it accepts expired tokens and tokens minted for another tenant.

**Cookie credentials (§3a).** A guard that also accepts the `axiam_access` cookie must apply the
double-submit CSRF check, so the cookie extractor takes the request method and the
`X-CSRF-Token` header. Try the bearer header first (it is exempt):

```cpp
if (auto bearer = axiam::TokenAuthenticator::bearer_from_authorization(r.header("Authorization"))) {
    return bearer;
}
return axiam::TokenAuthenticator::token_from_cookie_header(
    r.header("Cookie"), r.method(), r.header("X-CSRF-Token"));   // throws AuthzError (403)
```

The one-argument `token_from_cookie_header()` is deprecated and returns `std::nullopt` for every header.

#### The session-revocation feed (§10.4, contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued
and has not expired, never that the session behind it still exists. A logout or a
role removal does not reach a token already in a caller's hands until it expires
— up to fifteen minutes. The documented answer has been "route the decision
through gRPC introspection instead", which is correct and costs a round trip
**per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of the
sessions revoked within the last access-token lifetime. Attach a poller and the
authenticator rejects a revoked session within **one poll interval** instead, for
one cacheable fetch per interval:

```cpp
#include <axiam/http_curl.hpp>
#include <axiam/revocation.hpp>

axiam::RevocationFeed feed(axiam::CurlTransport::make_transport({}),
                           "https://iam.example.com");

axiam::AuthenticatorOptions options;
options.expected_audience = "axiam:user";
options.revocation_feed = &feed;          // non-owning; must outlive the authenticator
axiam::TokenAuthenticator auth(client.jwks(), tenant_id, options);
```

**It is not a control, and every property follows from that.** It is null unless
you set it, and left null the authenticator is exactly the one it was. Polls run
in the background, on a thread of the feed's own, one at a time: a check that
finds a poll due starts it and is answered from the held set, and only checks made
before the first poll has ended wait for it, at most 5 s. A feed that is *down* is
not retried on every request either, because the interval is measured from the last
*attempt*. The held set is dropped once the document's `ttl` has passed since the
last good poll; `Retry-After`, `ETag` and `Cache-Control: max-age` are honoured;
and three failed polls in a row are reported once, to `set_report()` or to
`std::clog`, as is the next success. Give the feed a transport built with your
custom CA: it is the only TLS configuration the poll has. The transport is called
from the feed's thread, and the destructor waits for a poll in flight. And it **never fails closed**: an unreachable feed, a non-`200`, a
body that does not parse, or an `alg` this build does not know all behave exactly
as no feed at all — and specifically not as an empty list, which would assert
that nothing has been revoked and is a guard silently honouring no revocations
while appearing to honour them. Every rule above runs first and still decides;
the feed can only ever turn an accept into a reject, and the `AuthError` it
throws names the session rather than the credential.

A token with no `sid` — a client-credentials token, an RPT, a token exchange — is
never matched against it, and asks the feed no question at all. There is no
session behind one, and hashing `jti` instead would match nothing while looking
like it worked.

`kDefaultRevocationPollInterval` is 30 s and `kMinRevocationPollInterval` clamps
anything shorter to 15; the cached set is bounded at `kMaxRevocationEntries`, and
a document larger than the bound is treated as unusable rather than truncated — a
truncated set is a guard that admits some revoked sessions and reports none. A
`RevocationFeed` is thread-safe: share one across the authenticators that should
poll once between them rather than once each.

### Declarative helpers (§11)

```cpp
#include <axiam/guard.hpp>

void handler(axiam::Client& client, const std::optional<axiam::AxiamUser>& user) {
    axiam::require_auth(user);                        // 401 if unauthenticated
    axiam::require_role(user, {"editor", "admin"});   // local check of the `roles` claim, 403
    axiam::require_scope(user, {"orders:write"});     // local check of the `scope` claim, 403
    AXIAM_REQUIRE_ACCESS(client, user, "read", "9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c");  // 403 if denied
    // ... proceed ...
}
```

`require_access` propagates `subject_id = user.user_id` (§11.2), fails closed on
transport errors (§11.5), and never caches decisions (§11.6). Because it asks about another
subject, the account your application is signed in as needs the `authz:check_as` permission
(§11.2 rule 13); without it every `require_access` call is refused with `403`.

**`require_role` and `require_scope` read different claims, and never each other's (§11.2 rule 11).**
`require_role` matches a role name exactly (case-sensitive) against the access token's `roles`
claim, never `scope`. A token with no `roles` claim, a `roles` claim that is not an array of strings
(`["admin", 7]` and `["admin", null]` included, whole claim refused), or `[]` fails every call with
403; `AxiamUser::roles_claim_present` tells absent or malformed (`false`: ask for the scope) from
`[]` (`true` with an empty `roles`: the user holds none). `require_scope` splits the `scope` claim
on single spaces and compares each entry whole, so `administrator` does not satisfy `admin`; no
`scope` claim, or one that is not a string, is a 403. Both are local (no server round-trip) and
coarser than `require_access`, which evaluates the engine live and stays the authoritative check;
role names are tenant-defined.

**The application must request the `roles` scope (rule 11(e), (f)).** Add `roles` to the scope
passed to the authorization request (or to `login_client_credentials`), and have the administrator
add `roles` to the client's registered scopes; this SDK never adds it itself, and a client not
registered for it is refused `invalid_scope`. Without it the server issues no `roles` claim and every
`require_role` is a 403. The claim is a sorted array of role **names** (roles assigned with no
resource), a snapshot taken when the token is minted and recomputed on each refresh, so it is stale
for at most one access-token lifetime (15 minutes by default); it never appears in an ID token, a
UserInfo response, an RPT (§20), a console sign-in's session token (§5.1 `login`) or the token of an
mTLS device login (`authenticate_device()`), where `require_role` fails closed; an OAuth2 client's own
client-credentials token always carries `[]`, since a client holds no roles.

### Decision reason codes (§11 rule 9)

Every `AccessDecision` — from `check_access`, `can`, and each element of
`batch_check` — carries a `reason_code` alongside `allowed`:

| `axiam::ReasonCode::` | value | meaning |
|---|---|---|
| `kAllowed` | `allowed` | an allow grant matched and no deny did |
| `kNoGrant` | `no_grant` | nothing matched — default deny |
| `kDeniedByRule` | `denied_by_rule` | an explicit deny rule matched and overrode any allow |

The two refusals are both `allowed == false`, but they mean opposite things to
the person on the other end: `no_grant` says *ask an admin for access*,
`denied_by_rule` says *an admin has already decided*. Branch on the code when
you are telling a user what to do next:

```cpp
axiam::AccessDecision d = client.check_access("docs:edit", doc_id);
if (!d.allowed) {
    if (d.reason_code == axiam::ReasonCode::kNoGrant)
        show_request_access_button();
    else
        show_plain_denied_message();   // a rule, or a code we don't know
}
```

Three things this field deliberately is **not**:

- **Not an `enum class`.** An unrecognised code is surfaced verbatim, so the
  server can add a fourth code without turning every deployed client into a
  decode failure. Compare against the constants and let anything unknown fall
  through to a default branch.
- **Not the decision.** The outcome is carried by `allowed` alone. Never
  re-derive allow/deny from the code.
- **Not guaranteed present.** A server older than this clause omits the field
  and `reason_code` is `std::nullopt` — that is absence, not an error.

Enforcement is unchanged: `require_access` throws `AuthzError` (403) for both
refusals. The clause is about reporting, and the guard must not vary its
behaviour on the code.

### Webhook signature verification (§13)

AXIAM signs every delivery:
`X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>`, where
`v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and
`v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`.
`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server
signs with the new and the previous secret until the grace window ends.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `require_v2`: without it, somebody who captured a delivery can strip the new signature and
replay the body for up to five minutes under another delivery id.

```cpp
#include <axiam/webhook.hpp>

// `raw_body` MUST be the exact bytes received off the wire — never a
// re-serialization of parsed JSON, which changes key order and whitespace and
// breaks the MAC.
axiam::webhook::Options opts;
opts.event_type  = request.header("X-Axiam-Event");
opts.delivery_id = request.header("X-Axiam-Delivery");
opts.require_v2  = true;  // AXIAM 1.9.0 or later
// opts.tolerance defaults to 300s, applied in BOTH directions.

auto result = axiam::webhook::verify(
    axiam::Sensitive<std::string>(webhook_secret),
    request.header("X-Axiam-Signature"),
    raw_body,
    opts);

if (!result) {
    return respond(400, result.error_message());   // typed, never leaks the MAC
}

// Deduplicate on (this webhook, delivery_id), from a v2 result only. Claim the key
// atomically (set-if-absent) with a short lease; `store` stands for your own.
std::string key;
if (result.event.signature_version == axiam::webhook::SignatureVersion::kV2) {
    key = "orders-webhook:" + result.event.delivery_id;
    if (!store.claim(key, std::chrono::seconds(30))) {
        // Done: 200, without doing the work again. Still in progress: 503.
        return respond(store.is_done(key) ? 200 : 503, "");
    }
}
if (!handle(result.event)) {
    if (!key.empty()) store.release(key);  // let the retry run
    return respond(500, "try again");
}
if (!key.empty()) store.done(key, std::chrono::hours(24));  // only after the work succeeded
return respond(200, "");
```

**Deduplication.** The SDK ships no store. The key is the webhook plus `delivery_id`, only from a
result verified with `v2`. A key that is **done** is answered `2xx` without doing the work again. One
that is **in progress** is answered `503`, so that the sender tries again. A **new** one is claimed
atomically with a short lease (set-if-absent), then the work is done, then the key is marked done and
kept at least as long as the webhook retries and never less than 24 hours; release it on failure. The
server retries at most `retry_policy.max_retries` times (5 by default, possibly 0), so the lease must
be shorter than the retry time that remains. Never key on the signature, `t` or the body. With a `v1`
result there is no safe key. Give each webhook its own secret.

After `v1`, `delivery_id` is empty and `event_type` is the body's `event` member. **It may be empty**:
AXIAM's user events have no `event` member. Do not read `X-Axiam-Event` instead, which `v1` does not
cover; upgrade the server first, then require `v2`.
`verify_or_throw(...)` is the exception-based twin (`axiam::webhook::VerifyException`).

---

## Retry, memo, shutdown and telemetry (§16–§19)

Retry is **on by default** and applies only to operations that change no server
state — `check_access`, `can`, `batch_check` and the JWKS fetch. That is not the
same as "HTTP GET": the authorization check is a `POST` with a body and is the
operation this policy exists for. `login`, `verify_mfa`, `logout`, `refresh` and
`authenticate_device` are never retried automatically, both because they change
state and because their credentials are single-use.

**A write that is never retried arrives once** (contract 1.60, §34.2 P11). "Never retried"
includes libcurl's own transparent re-send of a request over a pooled connection that
turned out dead — which could deliver a write the server already applied. So every request
that is not a `GET` and that the SDK does not itself repeat (`HttpRequest::replayable`
false: every `login`, `logout`, `refresh`, management write, OAuth2 grant that §16.2 names
ineligible, …) goes on a fresh connection (`CURLOPT_FRESH_CONNECT`) that is not reused
afterwards (`CURLOPT_FORBID_REUSE`); a server that reads it and drops the connection
unanswered receives it exactly once. `GET`s and the requests §16 does retry keep the
keep-alive pool.

The policy is 3 attempts, 200 ms base, 5 s cap, **full jitter** over
`[0, backoff]`, and `Retry-After` honored as a **floor** — it can lengthen a wait,
never shorten one, so a `Retry-After: 0` cannot defeat the backoff. Only the
switch is public; the attempt cap, base and cap are deliberately not settable,
because §16.1 permits *lowering* the budget and never raising it.

```cpp
auto client = axiam::Client::builder()
    .base_url("https://iam.example.com")
    .tenant_slug("acme")
    .retry_enabled(false)                                  // §16: one attempt
    .decision_memo_ttl(std::chrono::seconds(5))            // §17: opt-in, off by default
    .telemetry_hook([](const axiam::TelemetryEvent& ev) {  // §19
        if (const auto* r = std::get_if<axiam::RetryEvent>(&ev)) {
            std::cerr << "retry " << r->operation << " attempt=" << r->attempt << "\n";
        }
    })
    .build();
```

> **Read-your-own-writes is not guaranteed** with the memo enabled. The staleness
> bound is the TTL in *both* directions: a grant revoked on the server can still
> read as allowed for up to the TTL, and a grant just *added* can still read as
> denied for up to the TTL. An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. A TTL above 5 s is
> **clamped** to 5 s, and the clamp is announced through the `ConfigClampedEvent`
> rather than applied in silence.

`TelemetryEvent` is a closed `std::variant` over six structs with fixed member
lists and no maps (the sixth, `SsfUnjudgedEvent`, is new in 1.0.0: a visitor with an
exhaustive overload set needs a case for it), which is what makes "no event carries a token" checkable by
reading one declaration. Events carry the *path template*
(`/api/v1/authz/check`), never a URL with ids substituted in — a metric label
with a UUID in it is a cardinality bomb — and a retried call emits one
`RequestStartEvent`/`RequestEndEvent` pair per **attempt**, so a caller can count
real wire calls. The hook runs on the calling thread and must not block;
buffering is yours to choose. A hook that throws cannot fail the operation that
fired it.

`close()` releases the transport and its connection pool and clears the cookie
jar, the CSRF token and the memo. It issues **no request** — it does not log out,
because the server-side session deliberately outlives the client object. It is
idempotent, and any operation attempted afterwards throws `NetworkError` naming
the cause rather than silently reconnecting. The destructor releases whatever
`close()` has not, so a `Client` that simply goes out of scope still frees its
transport.

---

## TLS & mTLS (§6 / §6.1)

Strict server verification is **always on** (`CURLOPT_SSL_VERIFYPEER=1`,
`CURLOPT_SSL_VERIFYHOST=2`). There is **no** API to disable it — the only trust
escape hatch is adding a custom CA.

**`https` only** (§6, contract 1.77, no opt-out). Every address this SDK sends a
request to must be `https://`; `http://` is accepted only when the host, as
libcurl's parser reads it, is `localhost`, an address in `127.0.0.0/8` or `[::1]`.
`Client::Builder::build()`, `JwksVerifier`, `RevocationFeed` and `SsfReceiver`
throw `std::invalid_argument` naming the option, so a misconfiguration cannot
send credentials, cookies, the CSRF token or the tenant header in cleartext. An
endpoint an OIDC, UMA or SSF discovery document names is judged the same way,
each by itself, and the operation that needs a refused one throws `AuthError` (the
SSF receiver: `NetworkError`) before any request to it. The browser addresses
(`authorization_endpoint`, `end_session_endpoint`) are handed to your
application as the server names them.

**What a custom CA does.** The bundle goes to libcurl as `CURLOPT_CAINFO_BLOB`, in
place of its default bundle file. Whether the system roots stay trusted beside it
depends on your libcurl build: one with a built-in CA **directory** (Debian,
Ubuntu) still reads it, so the bundle is added; one configured with a bundle file
only trusts **your bundle and nothing else**. If you must reach both public and
private hosts, put every root you need into the bundle.

```cpp
auto client = axiam::Client::builder()
    .base_url("https://dev.axiam.local")
    .tenant_slug("acme")
    .org_slug("acme")                                 // §5.1: org context alongside tenant
    .with_custom_ca(dev_ca_pem)                       // §6: PEM only
    .with_client_cert(device_cert_pem, device_key_pem) // §6.1: mTLS identity
    .build();

auto device = client.authenticate_device();  // POST /api/v1/auth/device
```

**`authenticate_device()` (§6.1 rules 6–10, contract 1.51).** One call, no
body, three fields back — `DeviceAuth{ access_token, token_type, expires_in }`
— and the token is **adopted as this client's own credential**, exactly as
`login()` adopts a session: every request this client makes from here presents
it as `Authorization: Bearer <token>` and withholds any cookie a prior session
on this client left in the jar (the server reads `axiam_access` before
`Authorization`, so a stale cookie would otherwise keep the client acting as
the earlier principal). Reachable **only** on a client built with
`with_client_cert()` — on any other client this throws `AuthError`
client-side, with zero wire calls, since the server would answer `401`
regardless. Rule 7 prefers a compile-time gate "where the type system can
express that"; this SDK enforces it at run time instead, because a certificate
is one option on the single `Client::Builder`, and a compile-time gate would
mean splitting `Client` into two types, a break no other part of 1.51 asks for. There is **no refresh token** for this credential (a server
decision, D-6 of the dogfooding remediation plan): a later `401` on it is
surfaced as `AuthError` with **no** refresh attempt, and the caller
re-authenticates by calling `authenticate_device()` again. `service_accounts().rotate_secret()` for
the account that token belongs to ends it (contract 1.76), so the client drops it: the next call that
needs a session throws `AuthError` with no request, until you sign in again. A `429` (the
per-client-IP rate limit) is `NetworkError`, not `AuthError`, and is never
retried by this call.

**A change of session (§9 rules 8 to 10).** Each session has its own cookie jar, CSRF token and
refresh, so a late answer of an earlier session changes nothing in the current one. `logout()` and
`close()` drop the session at once, whatever the server answers. `logout()` then waits for a refresh
already on the wire, refreshes once itself if the access token is gone or refused, and throws unless
the logout is answered `204`; a refused refresh of its own is an error too, because it does not prove
that the session is over, and a refresh already on the wire that fails still lets the logout be sent
once. **After a failed `logout()` do not tell the person that they are signed out**: say that the
sign-out could not be confirmed. Until the next sign-in an
authenticated call throws `AuthError` without a request. A request, retry, poll or manifest
operation that a sign-in, logout or `close()` overtook throws `AuthError`: nothing is repeated under
another account, and a sign-in that a logout overtook signs nobody in. A `device_login` or
`ciba_await` poll also ends on an in-place tenant switch. Sign-ins are ordered by when they were
started: one that completes after a later-started one has signed the client in throws `AuthError`
and is not adopted, while a later one that fails does not stop an earlier one.

With the bundled transport, a sign-in answered `200` without a live session cookie throws
`AuthError` and changes nothing. A transport of your own holds the cookies itself, so the SDK cannot
check this; and if it ignores `HttpRequest::cookie_jar` it keeps one cookie store for all sessions,
which is yours to clear. With such a store, a `logout()` that a newer sign-in overtakes sends
nothing further and throws `AuthError`, so that it cannot end the newer session.

A request that carries your current password or a single-use proof (a TOTP code, a WebAuthn
`state_token`, a federation `state`, a reset, verification, setup, export or cancellation token) is
sent once: its `401` is returned and starts no refresh. `mfa_enroll`, `resend_own_verification` and
`webauthn_register_start` refresh once on a `401` and are sent again. With the credential of
`authenticate_device()`, `logout()` discards it, sends nothing and succeeds: that token names no
session. An application that holds a refresh token from the device grant ends that grant with
`revoke()`, which a public client may call.

**Held until replaced, on the caller's INTENT (CONTRACT 1.52 N4.4 (C-12)).**
The device credential is not permanent: it is replaced the instant any other
call completes a session on this client — `login()`, `login_opaque()`,
`verify_mfa()`, `mfa_setup_confirm()`, a WebAuthn ceremony, an SSO completion,
or `authenticate_device()` itself (a device re-authentication). `logout()`
clears it outright, and `has_session()` reports `false` afterwards.
`refresh()` never touches it, per rule 6's "there is no refresh token"
above.

**The token is certificate-bound, and §10.1 rule 9 applies to it.** When
AXIAM itself terminated the TLS handshake, `access_token` carries
`cnf: { "x5t#S256": … }` and is usable only on a connection presenting that
certificate. This client's own later calls qualify — the same identity is
presented on every request — but a **resource server verifying the token
itself** must go through `TokenAuthenticator::authenticate_sender_constrained`
(see [Authenticating a request](#authenticating-a-request-§10) above), never
the plain `authenticate()`, which has no certificate evidence and refuses a
bound token outright. `token_type` stays `"Bearer"` either way and is never
evidence of boundness.

The custom CA and the client identity are passed to libcurl as **in-memory
blobs** (`CURLOPT_CAINFO_BLOB`, `CURLOPT_SSLCERT_BLOB`, `CURLOPT_SSLKEY_BLOB`) —
no temporary files touch disk. The mTLS private key is held behind
`axiam::Sensitive<T>` and never logged.

`with_custom_ca` / `with_client_cert` accept **PEM only**; a non-PEM value throws
`std::invalid_argument` at construction.

**ECDSA P-384 and P-521 (contract 1.71, §34.15 (d)/(e)).** The client identity may be a PEM PKCS#8
ECDSA P-384 **or P-521** key (as well as RSA and Ed25519): libcurl hands it to OpenSSL, which signs
with both curves, so a §6.1 device holding a P-384 or P-521 key under a P-384 or P-521 CA presents
it with no extra configuration -- there is no curve this SDK must refuse at construction. Likewise
an AXIAM listener presenting a P-384 or P-521 leaf under a P-384 or P-521 CA trusted through
`with_custom_ca` verifies like any other chain; OpenSSL verifies both. `tests/test_contract_171.cpp`
runs a real loopback TLS 1.3 handshake for each curve, client and server side together. This
holds for the libcurl + OpenSSL build the SDK requires; a libcurl built on another TLS backend is
outside what is tested here. Nothing here touches process-global TLS state.

### Post-quantum key exchange (contract 1.70, §6.2)

AXIAM's listeners (REST and gRPC, device mTLS included) accept the hybrid group `X25519MLKEM768`
(ML-KEM-768 + X25519), but rustls picks the first group **in the client's order**, so a connection is
post-quantum only if the client asks. This SDK's REST transport asks, per connection:

| Transport | TLS stack | Offers `X25519MLKEM768` (first) from | Below that floor |
|---|---|---|---|
| REST | libcurl + OpenSSL | libcurl ≥ 7.73.0 whose active TLS backend is **OpenSSL ≥ 3.5**, the same OpenSSL this library links (e.g. Debian 13, Ubuntu 26.04) | classical key exchange (OpenSSL's own defaults: X25519 first), `rest == false`, nothing fails |
| gRPC, AMQP | — | not shipped by this SDK | — |

* **How.** The transport sets `CURLOPT_SSL_EC_CURVES` on each easy handle it owns, which libcurl's
  OpenSSL backend applies to the `SSL_CTX` of that connection only. The default order is
  `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (rule 7: for peers limited to the NIST
  curves), X25519, P-256, P-384, then OpenSSL's other default classical groups (X448, P-521,
  ffdhe2048, ffdhe3072). Key shares are sent for `X25519MLKEM768` and X25519 only. No pure ML-KEM
  group is offered. **This list overrides a group list configured in `openssl.cnf`** for the SDK's
  connections.
* **Prefer the strongest (rule 8, off by default).** `Client::Builder::prefer_strongest_kex(true)`
  (or `TlsConfig::prefer_strongest_kex`) lists `SecP384r1MLKEM1024` first, then `X25519MLKEM768`, for
  that client alone. It is a preference and fails no handshake. It costs a larger `ClientHello`
  (a second hybrid key share, about 1.7 KB).
* **Not a FIPS claim.** The groups use FIPS 203 ML-KEM and NIST curves, but whether a deployment is
  FIPS-validated depends on the cryptographic modules, not on group names.
* **Below the floor** -- OpenSSL 3.0 to 3.4 (Ubuntu 24.04 ships 3.0.13), a libcurl on another backend
  (GnuTLS, wolfSSL, mbedTLS, Schannel, Secure Transport, BoringSSL, AWS-LC, LibreSSL), a libcurl whose
  OpenSSL is not the one this library links, an OpenSSL whose providers do not accept the group (a
  FIPS-only configuration, say), or a build compiled against libcurl < 7.73.0 headers (the OpenSSL version is checked at run time
  only, so a binary built on an older OpenSSL offers the groups once it runs on 3.5) --
  the SDK sets **no** group list (naming a group the library does not know would fail the connection),
  the stack's classical defaults apply, `post_quantum_kex_available().rest` is `false`, and nothing fails.
* **Never required.** A server without the hybrid group is answered over X25519 or a NIST curve. There
  is no "require post-quantum" switch.
* **Nothing global.** No `OPENSSL_CONF`, no global OpenSSL configuration, no `curl_global_sslset`: only
  the handles the transport creates are configured. `tests/test_contract_170.cpp` asserts a fresh default
  `SSL_CTX` offers the same groups, and `OPENSSL_CONF` is unchanged, after a client has completed a handshake.
* **Honest about your transport.** `axiam::post_quantum_kex_available()` reports the bundled transport.
  `Client::post_quantum_kex_available()` reports the client's own: `rest` is `false` for a client built
  with `Builder::transport(...)`, because that transport is yours -- the SDK neither configures nor
  inspects it. Both answers are computed from the libraries actually loaded (libcurl's
  `curl_version_info()`, `OpenSSL_version()`, a probe on a throwaway `SSL_CTX`), never hard-coded, and
  do no network I/O.
* **Negotiated group (§6.2 rule 5).** `Client::negotiated_key_exchange_group()` returns the group the
  most recent handshake negotiated, by `NamedGroup` name (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`),
  read from libcurl's `CURLINFO_TLS_SSL_PTR` during the exchange. It is `"unknown"` where the TLS
  library cannot name the group, which includes any libcurl backend other than OpenSSL 3.0+ (the same
  library this one links); it replaces an earlier name. It is `std::nullopt` only while there was no TLS
  connection: before the first request, after `close()`, and for a caller-supplied transport.

```cpp
auto client = axiam::Client::builder()
    .base_url("https://axiam.example.com")
    .tenant_slug("acme")
    .build();
if (!client.post_quantum_kex_available().rest) {
    // OpenSSL < 3.5 (or another libcurl backend): classical key exchange, still strict TLS.
}
client.uma_discover();  // any request
auto group = client.negotiated_key_exchange_group();  // e.g. "X25519MLKEM768"
```

`tests/test_contract_170.cpp` runs §6.2's required tests (the order of the `ClientHello`, a
`SecP256r1MLKEM768`-only server and the `prefer_strongest_kex` order included) against local TLS 1.3 servers trusted
through `with_custom_ca`: a hybrid-only server (in-process OpenSSL where the linked OpenSSL has ML-KEM,
otherwise a small Go ≥ 1.24 program built at test time; the handshake must succeed and read
`X25519MLKEM768` where `rest` is true, and must **fail** where it is false), an X25519-only server
(succeeds everywhere, reads `x25519`), and the no-global-state check. If neither a 3.5+ OpenSSL nor Go
is available, only the hybrid-server half is skipped, with a message.

### TLS 1.3 minimum (contract 1.73, §6.3)

Every connection the bundled libcurl transport opens -- REST calls, JWKS and discovery fetches, and
§6.1 mTLS -- requires **TLS 1.3**: each easy handle is created with
`CURLOPT_SSLVERSION = CURL_SSLVERSION_TLSv1_3`, so TLS 1.2 and older are never offered. The floor is
per handle (no global OpenSSL or libcurl setting changes), sits alongside the §6.2 group list above,
and has no opt-out. A peer that speaks only TLS 1.2 -- a load balancer or ingress in front of AXIAM,
say -- fails the handshake with a `NetworkError` whose message carries OpenSSL's reason (e.g.
`tlsv1 alert protocol version`). Building needs libcurl ≥ 7.52.0, the first with the option.

Floor enforced by the caller: a transport supplied through `Builder::transport(...)` is yours, and
its TLS settings are too. `tests/test_contract_173.cpp` checks that a local TLS 1.2-only server is
refused and a TLS 1.3 one reached, both trusted through `with_custom_ca`.

### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the
handshake, before it has seen a byte of HTTP, so "request one on
`/oauth2/token` but not on `/oauth2/authorize`" is not something a single
listener can do. A deployment that wants both runs two — and
`mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client is built with `with_client_cert`, every request it makes presents
that certificate, so the §12 operations **prefer the alias** over the top-level
entry of the same name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidc_exchange`, `oidc_refresh`, `login_client_credentials`, `device_poll`, `token_exchange`, `ciba_poll` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `device_authorize` | `device_authorization_endpoint` |
| `oidc_par` | `pushed_authorization_request_endpoint` |
| `ciba_initiate` | `backchannel_authentication_endpoint` (the seventh alias, contract 1.58) |

The parsed document exposes them as `OidcConfiguration::mtls_endpoint_aliases`,
an `std::optional<MtlsEndpointAliases>`. Three things this deliberately does
**not** do:

- **A disengaged `mtls_endpoint_aliases` is not an error.** It means "this
  deployment terminates mutual TLS on the issuer's own host", so the
  conventional endpoints keep being used. A deployment running
  `client_auth = optional` on one listener serves both populations there and
  correctly publishes nothing. The same holds one level in: every member of
  `MtlsEndpointAliases` is itself optional, and an endpoint the object does not
  name falls back rather than failing the document.
- **No alias is ever synthesised.** Only the seven endpoints §21.3.1 lists (RFC
  8705 §5's six plus CIBA's `backchannel_authentication_endpoint`) can be aliased — never `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`. The first two are front-channel and the third is public key
  material; sending a browser to an mTLS host raises a native
  certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4
  rule 3 still requires a token's `iss` to equal the document's `issuer` by
  exact string comparison, including for a token minted at an alias endpoint —
  the expected issuer is never derived from the host that was called.

A client built without `with_client_cert` keeps using the top-level endpoints
even when the document publishes aliases: the alias exists for the handshake,
and there is no handshake to make.

#### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate throws `AuthError`
rather than reverting to the top-level endpoint. Falling back looks like the safe
answer and is the dangerous one: the caller asked to authenticate with a
certificate, the operator published something unusable, and sending the
certificate to the front-channel host authenticates nothing while appearing to
work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme
weaker than the top-level endpoint the alias replaces**. The second compares like
with like: an alias substitutes for exactly one endpoint, so `https` → `http` is
a downgrade, while `http` → `http` is a development deployment and is accepted.

It is an `AuthError`, not a `NetworkError`, and that is not cosmetic: §16.3
retries `NetworkError` and only `NetworkError`, so the other choice would have
attempted a permanent, deterministic misconfiguration three times and reported it
as transient.

The refusal is per endpoint, like the fallback itself: one malformed alias stops
the calls that would have used it and leaves every other endpoint working. And a
client built without `with_client_cert` never reads the member at all, not even
to validate it, so a deployment whose aliases are malformed cannot break the
clients that never use them.

---

## OPAQUE — RFC 9807 (§23)

`login_opaque()` proves the password to the server without the password — or
anything from which it can be cheaply recovered — ever crossing the wire. The
server stores a **registration record** sealed under a tenant-scoped oblivious
PRF instead of a password hash, and what travels is a blinded group element and
a MAC, neither of which is useful without that record *and* the tenant's OPRF
seed.

```cpp
axiam::LoginResult result = client.login_opaque("alice", password);
```

It takes the same arguments as `login()` and returns the same `LoginResult`,
MFA branch included, so switching a tenant to OPAQUE needs no change to how the
result is handled. A runnable end-to-end example, including the fallback and the
enrolment call, is [`examples/opaque_login.cpp`](examples/opaque_login.cpp).

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh sees
  every plaintext password today; under OPAQUE it sees `KE1` and `KE3`;
- an accidental request-body log, a heap dump or a crash reporter can no longer
  capture a plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** This is the
  substantive gain over the SRP-6a this replaces. An SRP verifier is
  `g^x mod N` with a public salt: anyone holding the database can grind
  candidate passwords locally, at one KDF evaluation each. An OPAQUE record is
  sealed under the tenant's OPRF seed, so an attacker who takes the records and
  not the seed has nothing to grind against at all. The property is called
  pre-computation resistance and SRP does not have it.

It does **not** protect against a compromised AXIAM server, and this SDK does
not claim it does.

### This SDK does not implement OPAQUE, and that is the design

CONTRACT.md §23.1 forbids it. OPAQUE needs an oblivious PRF, `hash_to_curve`,
`expand_message_xmd`, an envelope construction and a three-message authenticated
key exchange; eleven independent implementations of that is eleven chances to be
subtly and silently wrong, in a way test vectors do not catch because the wrong
answer is still a well-formed group element.

So this SDK binds **`libaxiam_opaque_ffi`**, the C ABI of the same audited
`opaque-ke` core the AXIAM server runs. There is no cryptography in
`src/opaque.cpp`.

The library is a **per-platform release asset** of
[`ilpanich/axiam-opaque`](https://github.com/ilpanich/axiam-opaque), resolved
with `dlopen` at **run time** rather than linked. A consumer who never uses
OPAQUE therefore needs nothing extra at build time — and
`Client::opaque_available()` can honestly answer `false`. Where it is looked for:

- **`AXIAM_OPAQUE_LIBRARY`**, when set, is the only candidate. It must be an
  **absolute** path; a relative one is refused (it would resolve against the
  process working directory). In a set-user-ID or set-group-ID program it is
  ignored, as is `LD_LIBRARY_PATH` below: the environment there belongs to the
  invoking user, not the operator.
- **macOS:** otherwise only `libaxiam_opaque_ffi.dylib` in the directory of the
  image that holds this SDK — the shared `axiam_cpp` library, or your executable
  when you link the static one — opened by absolute path. The SDK never hands
  `dlopen` a bare name there, because dyld's leaf-name search may consult the
  working directory. If that file is absent, OPAQUE is unavailable until
  `AXIAM_OPAQUE_LIBRARY` is set.
- **Linux and other ELF platforms:** otherwise the bare `libaxiam_opaque_ffi.so`
  through the dynamic loader's own search. That search does not include the working
  directory, with two caveats: an **empty or relative element in `LD_LIBRARY_PATH`**
  (`a::b`, a leading or trailing `:`, `lib`) is read against it, so the SDK **refuses**
  the bare name then — OPAQUE is unavailable, with an error naming both variables,
  until you fix `LD_LIBRARY_PATH` or set `AXIAM_OPAQUE_LIBRARY`; and a **relative
  `DT_RUNPATH` / `DT_RPATH`** in your executable is outside the SDK's control, so
  build without one (or set `AXIAM_OPAQUE_LIBRARY`).

```sh
export AXIAM_OPAQUE_LIBRARY=/usr/local/lib/libaxiam_opaque_ffi.so
```

```cpp
if (!client.opaque_available()) { /* ask BEFORE collecting a password */ }
```

### Your OpenSSL version no longer decides which tenants work

SRP was **conditional** here, and awkwardly so. The arithmetic was `BN_mod_exp`,
available everywhere, but **Argon2id arrives as an `EVP_KDF` only in OpenSSL
3.2** — and it is what a default-configured AXIAM tenant names. A build against
an older libcrypto had to refuse such a tenant outright (substituting PBKDF2
would derive a different `x` and surface as "invalid password"), so operators
either upgraded OpenSSL or weakened the tenant to `pbkdf2_sha256`.

That is gone. Key stretching happens inside `libaxiam_opaque_ffi`, so this SDK
serves `argon2id` and `scrypt` tenants against any OpenSSL it links, and
`srp::argon2_available()` has no successor because it has no question left to
answer.

One condition remains, and it is honest rather than hidden:
`Client::opaque_available()` reports whether the shared library is present.
Unlike the `Client::srp_available()` it replaces — which returned `true`
unconditionally while an `argon2id` tenant still failed at login — a `true` here
**is** a promise that every tenant will work.

### The server names the cost, every time

The `*/start` response names the key-stretching function and its parameters for
**that exchange**. This SDK never caches them across exchanges and never
defaults them locally:

| rule | what it means here |
|---|---|
| §23.4 rule 2 | costs come from the server per exchange — a credential enrolled under one cost keeps working after a tenant raises its policy, so a client that guessed would derive a different randomized password and report "invalid password" for a correct one |
| §23.4 rule 3 | an unrecognised `ksf` is **refused**, never substituted |
| §23.4 rule 5 | a cost field that does not apply to the named function is **absent, not zero** — which is why every cost in `OpaqueKsfParams` is a `std::optional<unsigned>` rather than a zero-defaulted `unsigned` |
| §23.4 rule 7 | nothing is sent to `login/finish` once the envelope fails to open — and what happens next is decided by the tenant's `mode`, below |

Costs are additionally range-checked here, so a refusal names the field:

| field | accepted band |
|---|---|
| `memory_kib` | 8192 – 1048576 (8 MiB – 1 GiB) |
| `iterations` | 1 – 10 |
| `parallelism` | 1 – 16 |
| `log_n` | 14 – 20 |
| `r`, `p` | 1 – 16 |

A server is trusted to name its own policy, not to name a cost that would wedge
every device an account owns. The library range-checks too; doing it here as
well means the error says which field.

### One round trip, and no server-proof step

SRP had to guess a group before the server named one, and restart the exchange
if it guessed wrong. `KE1` does not depend on the key-stretching function, so
there is no such dance.

And where the old §23.3 rule 6 had to mandate an `M2` check **in capitals** —
because an SDK that skipped it implemented only half the protocol and no test
would notice — RFC 9807's AKE authenticates the server during the handshake.
Opening `KE2` *is* the proof that the server holds the record. Mutual
authentication is no longer something a client can forget.

### Tenant policy, and the errors that are not credential failures

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `login()` | `login_opaque()` |
|---|---|---|
| `disabled` (default) | works | `NetworkError` — the start endpoints answer `404` |
| `optional` | works | works, and a failed exchange **falls back to `login()`** |
| `required` | `AuthzError` (`opaque_required`) | works |

Neither is an `AuthError`:

- `NetworkError` from `login_opaque()` means *this tenant does not offer
  OPAQUE*, *`libaxiam_opaque_ffi` is not installed*, *the server named a
  key-stretching function this SDK cannot ask for*, or *the response was not the
  shape §23 defines* — a property of the tenant, the build or the deployment,
  never of any user. Fall back to `login()`.
- `AuthzError` from `login()` means *this tenant refuses password login*. The
  credentials were never examined. Telling a user their perfectly good password
  is invalid is the failure this mapping exists to prevent.

`AuthError` from `login_opaque()` means the envelope did not open: a wrong
password, an account that does not exist, an account with no registration
record, or a server that does not hold one — indistinguishable by design, and
the whole credential check now that both halves of mutual authentication live in
it. Nothing is sent to `login/finish` after it.

### The `optional` fallback, and why it is not yours to write (§23.4 rule 7)

`login/start` reports the tenant's mode back to the client, and that field —
**and nothing else** — decides what a failed exchange does next. `login_opaque()`
handles both branches itself:

| reported mode | a `KE2` that does not open |
|---|---|
| `optional` | retried once over `POST /api/v1/auth/login`, same username and password; you get that call's outcome — its `LoginResult` on success, its error on failure |
| `required` | `AuthError`, and no retry |
| no `mode` field (a server older than contract 1.29) | `AuthError`, and no retry |
| anything else | `AuthError`, and no retry — fail closed |

The `optional` branch is not a convenience. `optional` is the state a tenant
lives in for the whole migration, and **every account has no registration record
the moment an operator enables OPAQUE** — records accrue only as passwords are
next set. A client that treated the failed exchange as final would lock out every
user of the tenant, which is precisely the outcome `optional` exists to avoid.
Under `required` the opposite holds: `/auth/login` answers `403 opaque_required`
to every principal before looking at a credential, so a retry would put a
plaintext password on the wire for nothing.

So do **not** hand-roll a fallback of your own around `AuthError`. Under
`required` it is exactly the mistake the mode exists to prevent, and under
`optional` this SDK has already made the attempt — a second one is a second
plaintext password on the wire and a second Argon2id cost.

The reported mode is **not downgrade protection**, and this SDK does not present
it as one: a hostile server that wanted the plaintext could answer `404` and get
a fallback whatever mode it claims. What closes that is `required` itself,
server-side.

`required` refuses **every** principal in the tenant, not only the enrolled
ones. Splitting the response on whether an account has a record would turn
`/auth/login` into an enumeration oracle costing one junk password per name. It
also means `required` locks out anyone not yet enrolled: a record needs the
plaintext password, and a stored Argon2id hash is not invertible, so nobody can
be enrolled retroactively. Operators turn it on last, after a password-reset
campaign.

### Enrolment

The server cannot build a registration record, so any request that **sets** a
password has to carry one. `opaque_enrollment()` produces the `opaque` object
for `POST /api/v1/users`, `/auth/password/change`, `/auth/reset/confirm` and
`/admin/bootstrap`:

```cpp
axiam::OpaqueEnrollment enrolment = client.opaque_enrollment(new_password);
// ... attach opaque_session + registration_record as the request's `opaque` member
```

The typed management API takes its own type for the same two values; convert with
`to_management_model()`:

```cpp
request.opaque = client.opaque_enrollment(new_password).to_management_model(); // CreateUserRequest
```

Three things differ from the `srp_enrollment()` it replaces, and all three are
improvements:

- **It performs I/O** — one `register/start` round trip. OPAQUE's envelope is
  sealed under the server's oblivious PRF, so there is no offline computation
  that produces a valid record. The SRP version was pure.
- **There is no `identity` argument.** SRP derived `x` over
  `identity ":" password` using the identity the challenge endpoint handed back,
  so passing an email where a username was wanted produced a verifier no login
  could ever satisfy — and **renaming a user invalidated their verifier**, which
  the server had to clear. An OPAQUE record binds to a credential identifier the
  server chooses. A rename is now just a rename.
- **There is no `group` and no `params`.** Those come from the `register/start`
  response, so a caller cannot pick a cost the server will not honour.

`registration_record` is credential material: never log it.

### Cost

`login_opaque()` runs the tenant's key-stretching function: Argon2id at 19 MiB
and t=2 by default, which is tens to hundreds of milliseconds of CPU plus that
memory, per login attempt. That cost is the point — it is what makes a stolen
record expensive to attack even by someone holding the OPRF seed. It is
synchronous and blocking; size your request handling accordingly, since
`login()` has no such cost.

### Cryptographic parameters

`OPAQUE-3DH` over **ristretto255**, with **SHA-512**, **HKDF-SHA-512** and
**HMAC-SHA-512**. The ciphersuite is fixed in `libaxiam_opaque_ffi`; it is not
negotiated and is deliberately **not** read from the server, because a
server-selected ciphersuite is a downgrade channel.

The bundled RFC 5054 group constants are gone with the arithmetic, and so is the
"never accept a modulus from the server" rule they needed.

### Handle lifetime

`opaque::Exchange` owns one native allocation and is move-only. It is
single-use — a `finish` spends it — and `close()` is idempotent, so the
destructor is a backstop rather than the mechanism: an exchange abandoned on any
failure path (a refused key-stretching function, a malformed response, a non-200
start) is released when it goes out of scope.

The key-stretching handle is built **before** the exchange state is spent, and
the order is load-bearing: built the other way round, a server that names a cost
outside the accepted band would leave the state unreachable — a leaked native
allocation once per login attempt, and the steady state for a misconfigured
tenant. Two tests pin the ordering, and two more pin that moving either handle
type releases exactly once.

### Zeroization

§23.4 rule 8 requires clearing what can be cleared, and C++ is a language where
it can be. `KE1` and the `RegistrationRequest` are `OPENSSL_cleanse`d before
their buffers are released, including on the move paths, because a move of a
short string is a copy and the moved-from buffer would otherwise still hold it.
The sensitive derivations themselves happen and are cleared on the Rust side of
the ABI. The suite runs clean under ASan and UBSan with leak detection on.

The one thing this SDK cannot clear is the `const std::string&` you hand it —
that memory is yours.

## Build from source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DAXIAM_BUILD_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Coverage (clang / llvm-cov or gcc / gcov): configure with
`-DAXIAM_ENABLE_COVERAGE=ON`.

---

## UMA 2.0 — Protection API and ticket grant (§20)

The resource-server side of User-Managed Access: register what you guard, ask
the authorization server what a caller would need, and redeem the resulting
ticket.

```cpp
// A PAT is a client-credentials token carrying `uma_protection` — never a user
// token, and never this client's own session (§20.2 rule 1).
const axiam::Sensitive<std::string> pat{protection_api_token};

const auto resource = client.uma_register_resource(pat, "invoice-7", "document", {"view"});

// The returned id IS the AXIAM resource id — no translation step.
const auto ticket = client.uma_request_ticket(pat, {{*resource.id, {"view"}}});

response.set_header("WWW-Authenticate",
                    axiam::uma_challenge_header("invoices", issuer, ticket));
```

…and on the client side, having caught that `401`:

```cpp
if (auto challenge = axiam::uma_parse_challenge(www_authenticate); challenge && challenge->ticket) {
    axiam::UmaExchangeTicketParams params;
    params.ticket = *challenge->ticket;
    params.claim_token = axiam::Sensitive<std::string>{users_access_token};
    params.credentials = {client_id, axiam::Sensitive<std::string>{client_secret}};
    const auto rpt = client.uma_exchange_ticket(params);
}
```

The rules this surface exists to enforce:

- **A ticket is never retried** — not on `5xx`, not on a transport failure, not
  on `invalid_grant`. It is the one documented exception to §16's retry policy,
  and a security rule rather than a performance one: the ticket is consumed
  *before* the exchange is evaluated, so a failed exchange has already spent it
  and a retry is a *second redemption*. Under concurrency that is exactly the
  redemption a server whose storage engine the SDK cannot attest may admit twice
  ([`ilpanich/axiam#302`](https://github.com/ilpanich/axiam/issues/302)).
  On failure, request a **new** ticket.
- **`uma_parse_challenge` does not exchange what it parsed.** The `as_uri` names
  an authorization server you have not necessarily chosen to trust.
- **`claim_token` is required, never defaulted.** An empty one, an empty PAT, or
  a client configured with only a tenant *slug* throws before any wire call, so
  a request that could not have succeeded never spends a ticket.
- **No auto-narrowing on `access_denied`.** A partial grant is refused whole.
- **The RPT is never adopted** as this client's credential, and
  `RequestingPartyToken` has no refresh-token member.
- **`uma_update_resource` replaces the scope list rather than merging it**, so
  omitting a scope removes it. There is no read-modify-write.

A refusal whose body is an `OAuth2ErrorResponse` throws `OAuthProtocolError`,
which **derives from `AuthError`** — the §2 taxonomy stays at three top-level
types, and a caller that only knows about `AuthError` still catches it. Dispatch
on `error_code()` rather than the HTTP status: §20.4 puts `access_denied` on a
`403` where RFC 8628's is a `400`, and the code is what stays correct if either
moves. The exception's `what()` carries the code, never the server's free text —
a description echoing the ticket must not reach a log line — and
`error_description()` surfaces that text separately for a caller who opts in.

### Emitting the challenge from the §11 guard

A server that sends this challenge sends its callers to fetch an RPT, so its
`TokenAuthenticator` must set `accept_permission_tokens = true` and
`expected_audience = "axiam:user"`; otherwise every RPT is a `401`.

The `require_access` overload that takes a `UmaChallenger` mints and formats the challenge for
you, so you do not hand-roll it on every denial:

```cpp
axiam::UmaChallenger challenger{"invoices", configuration.issuer, pat};

try {
    axiam::require_access(client, caller, "invoices:read", invoice_id, challenger);
} catch (const axiam::AuthzChallengeError& denial) {
    response.set_header("WWW-Authenticate", denial.challenge());  // send it; do not log it
    response.status(403);
}
```

`AuthzChallengeError` **derives from `AuthzError`**, so an adapter that knows nothing about UMA
catches what it always caught and returns the same 403; the addition can never turn a denial
into a different outcome. The challenge is not in `what()` — the value carries a live permission
ticket (§20.6), and `what()` is what ends up in a log line.

Two properties are deliberate, and both are asserted by counting Protection API calls:

- **Opt-in.** Emitting a challenge means minting a credential. A guard that did that on every
  denial by default would put a Protection API call — and a live ticket — behind every
  unauthorized request, which is a denial-of-service amplifier pointed at your own authorization
  server. The existing overloads are untouched; an allow mints nothing; an unauthenticated
  request mints nothing, because only a *resource denial* is answerable with a ticket.
- **A minting failure is not an escalation.** An expired PAT or an unreachable Protection API
  still surfaces the original `AuthzError` — never a 503 escaping from the mint, and never an
  allow.

The requested UMA scope is the AXIAM **action**, so the ticket asks for exactly the authority
that was refused and the engine's deny rules keep applying to whatever RPT comes back.

Both halves run in [`examples/uma_resource_server.cpp`](examples/uma_resource_server.cpp) and
[`examples/uma_client.cpp`](examples/uma_client.cpp).

## §12 OIDC, §12.7 logout, §14 device grant, §15 token exchange

These four shipped together in the contract-1.11 port ([`CONTRACT.md` §12.6](CONTRACT.md)).
They were previously deferred here, and the reasoning behind the reversal is
worth keeping. The original deferral argued from persona — this is a device- and
IoT-oriented SDK and the browser-redirect flow has no natural home in it — which
covered `oidc_begin` and `oidc_exchange` and none of the other seven operations.
`login_client_credentials` is the machine-to-machine login an embedded consumer
wants; `introspect` and `revoke` are ordinary questions a device asks about its
own credentials; §14 exists *because* a device cannot show a browser. Meanwhile
§20 had already given this SDK a `/oauth2/token` call, so it was speaking OAuth2
at the token endpoint anyway — without the shared discovery cache and ID-token
validation §12 specifies. The port removed a divergence rather than adding one.

```cpp
auto client = axiam::Client::builder()
                  .base_url("https://iam.example.com")
                  .tenant_id("11111111-1111-1111-1111-111111111111")  // UUID, not a slug
                  .oidc_client_id("example-rp")
                  .oidc_client_secret(secret)   // omit for a public client
                  .build();

const auto doc = client.oidc_discover();          // cached >= 5 min per client
const auto req = client.oidc_begin(doc, redirect_uri, "openid profile");
// No network I/O happened. Keep req.state, req.nonce, req.code_verifier AND your
// redirect_uri — §12.3 rule 1 means the SDK stores none of them.

axiam::OidcExchangeParams p;
p.code = code;                       p.code_verifier = req.code_verifier;
p.redirect_uri = redirect_uri;       p.nonce = req.nonce;
const auto tokens = client.oidc_exchange(p);
// tokens.id_claims is engaged only after every §12.4 rule passed; on any failure
// the WHOLE set is discarded (rule 7) and OidcValidationError::reason() names the
// rule.
```

**Breaking, contract 1.42 — the ID token no longer carries `email` or
`tenant_id`.** `IdTokenClaims::email` and `IdTokenClaims::tenant_id` now read
`std::nullopt` on every AXIAM login; so does `org_id`, which this struct has
never modelled. AXIAM stopped emitting all three (upstream
`crates/axiam-auth/src/token.rs`: hard-wired to `None`). OIDC Core §5.4 puts
scope-requested claims at the UserInfo endpoint for the authorization-code
flow, and an ID token is routinely forwarded as proof of an authentication
event — so anything placed in it travels further than the relying party that
asked for it.

Nothing was removed from this SDK. Both fields, and the code that parses them,
stay: this SDK is pointed at non-AXIAM OPs too, and plenty of them still send
`email` in the ID token. What changed is where you read them **from AXIAM**:

| you used to read | read this instead |
|---|---|
| `tokens.id_claims->email` | `login.user->email`, off the `LoginResult` from `Client::login()` |
| `tokens.id_claims->tenant_id` | `login.user->tenant_id` — the **access-token** claims, which §5.2 always specified |
| (`org_id`, never modelled here) | `login.user->org_id` |

Both identifiers are also always-present members of UserInfo. Neither moved;
the ID token was a third copy that nothing was specified to read.
`TokenAuthenticator` is **unaffected** — it reads `tenant_id` from the *access*
token and never looked at an ID token. Code that tests `if (claims->tenant_id)`
keeps compiling and now correctly takes the false branch; code that assumed the
claim was always engaged sees `std::nullopt`, not an empty string.

Three things this surface will not do, each because a section says so:

- **It stores no correlation values** (§12.3 rule 1). See above.
- **It never skips ID-token validation** and has no flag to. §12.4 rule 7 is
  all-or-nothing: a token set whose `id_token` fails any check is discarded
  whole, access and refresh tokens included.
- **It adopts nothing.** Every operation returns tokens; none becomes this
  client's own credential. §15.2 rule 5 makes that a MUST NOT for the exchanged
  token specifically, and this SDK takes one posture everywhere rather than two.

**Two new discovery members (contract 1.42, RFC 8414).**
`OidcConfiguration` gains `code_challenge_methods_supported` and
`token_endpoint_auth_signing_alg_values_supported`, both `std::vector<std::string>`
appended with a default so existing aggregate use keeps compiling. Both are
**informational only**: §12.5 pins this SDK to `S256` and §12.1 rule 3 keeps it
on `client_secret_post`, so nothing read there changes what it sends.

`openapi.json` marks both required as of 1.42, and this model still treats them
as absent-able — **empty means the member was absent, never `["S256"]`**.
[`CONTRACT.md` §21.5](CONTRACT.md) gives the reason: RFC 8414 defines no default
for `code_challenge_methods_supported`. This struct has to keep parsing a
non-AXIAM OP's document, and a required reading would reject documents this SDK
accepts today.

Two error types, two closed vocabularies, deliberately kept apart:
`OAuthProtocolError::error_code()` carries the server's OAuth2 `error`;
`OidcValidationError::reason()` carries the §12.3 rule 3 ID-token code. One of
each pair is nearly a homograph of the other (§14.2's terminal `expired_token`
against §12.4 rule 5's `token_expired`), so catching the wrong one is a mistake
the type system makes visible.

Note that `DeviceAuth` / `authenticate_device()` remains **§6.1 mTLS device
authentication** — a different mechanism from the §14 device *authorization
grant*, sharing a word.

**The device grant authenticates its client (contract 1.62, §14.1 rule 2).** Both endpoints
authenticate the client by the method it is registered for, as `/oauth2/token` does. A client built
with `oidc_client_secret()` sends it as `client_secret` in the **form body** at `device_authorize()`
**and** at every `device_poll()` — never as `Authorization: Basic`, whichever of `client_secret_post`
and `client_secret_basic` it is registered for (§12.1 rule 3 stands). A **public** client, the usual
device, sends `client_id` and no credential at either endpoint, and the SDK does not refuse to call
either from a client that has none. `device_poll()` sends `client_id` on every poll. A credential goes
out only when you configured one; a `401` with `{"error":"invalid_client"}` from either call is an
`OAuthProtocolError` with that `error`, sent once and never retried. An mTLS client
(`with_client_cert`) presents its certificate at both endpoints, on the alias host when the discovery
document names one. This SDK implements no `private_key_jwt` client assertion and generates no DPoP
proofs (§21.7.3), so a client registered for DPoP cannot be driven by it — the server refuses its
poll `401 invalid_client` — and `token_type` is read as the response says, never assumed `Bearer`.
A confidential client that sent no credential at `device_authorize()` before 1.1.0 must now configure
its secret.

Worked examples: [`examples/oidc_login.cpp`](examples/oidc_login.cpp),
[`examples/device_login.cpp`](examples/device_login.cpp),
[`examples/token_exchange.cpp`](examples/token_exchange.cpp).

### The four public login-provider operations (contract 1.37; rule 12a at 1.38)

Contract 1.37 added the operations a login *page* needs — which buttons to
render, and how to finish the two flows that cannot set a `SameSite=Strict`
cookie on their own response. They bring §12 to **thirteen** operations.

| Canonical | C++ | Endpoint |
|---|---|---|
| `sso_providers` | `sso_providers()` | `GET /api/v1/auth/federation/providers` |
| `sso_start_oauth2` | `sso_start_oauth2()` | `POST /api/v1/auth/federation/oauth2/start` |
| `sso_complete_oauth2` | `sso_complete_oauth2()` | `POST /api/v1/auth/federation/oauth2/callback` |
| `sso_complete_handoff` | `sso_complete_handoff()` | `POST /api/v1/auth/federation/handoff` |

```cpp
for (const auto& p : client.sso_providers(std::nullopt, typed_by_the_user)) {
    // §12.1 note 10: `protocol` selects the start operation. NEVER
    // provider_kind — a SAML config can carry provider_kind "google", and
    // guessing sends it to an endpoint the server refuses with 400.
    if (p.protocol == axiam::kFederationProtocolOidcConnect) {
        navigate(client.sso_start(p.id, callback_uri).authorize_url);
    } else if (p.protocol == axiam::kFederationProtocolOAuth2) {
        navigate(client.sso_start_oauth2(p.id, callback_uri).authorize_url);
    } else if (p.protocol == axiam::kFederationProtocolSaml) {
        begin_saml_login(p.id);        // not a §12 vocabulary operation
    }
    // anything else is a protocol this build predates — skip the button
}
```

- **An empty vector is a success, and the only success there is** (§12.1 note
  9). An unknown organization, a known one with no providers, and a request
  naming no organization at all all answer `200` with an empty array.
  `sso_providers()` never turns that into a not-found error and never refuses
  client-side for missing workspace context — the endpoint is shaped so it
  cannot enumerate org or tenant slugs, and restoring the distinction would
  restore the oracle. A caller learns it named the workspace wrongly at the
  start operations, where every failure is a uniform `401`.
- **`protocol` is the wire string, not an enum.** A closed enum would fail the
  parse of the whole list over one provider this build predates. An entry with
  no `id` or no `protocol` is dropped rather than failing the listing, so the
  buttons that *are* usable still render.
- **PKCE on the OAuth2 path is mandatory and entirely server-side** (note 11).
  This SDK computes no verifier and no challenge and sends neither. That path
  also carries **reduced assurance** — no ID token, so no signature, no `nonce`,
  no `aud`.
- **A handoff code is single-use and lives `kHandoffCodeTtlSeconds` seconds**
  (note 12). It arrives on the SPA callback in the `kHandoffQueryParam`
  (`axiam_handoff`) query parameter; redeem it from the same origin. Unknown,
  expired and already-redeemed all answer the same `401`, so a `401` is
  **terminal** — the code is gone either way, and this SDK issues the
  redemption exactly once.
- **A `400` is a configuration error, not a retry** (§12.1 rule 12a). On the
  SAML and Apple flows the `redirect_uri` must be on an origin the deployment
  accepts. §2 maps `400` to `NetworkError` — this taxonomy's
  configuration/programming-error member, as distinct from the `AuthError` a
  `401` gets. Never build a `redirect_uri` from a value the identity provider
  supplied.
- **Inheritance is resolved server-side** (note 13). `FederationProvider::inherited`
  tells you a provider belongs to the organization rather than the tenant; pass
  the `id` you were handed and let the server work out the rest.

### Native sign-in with a provider ID token (§37)

A mobile or desktop app that holds the ID token a Google, Apple or Facebook native SDK produced
presents it to AXIAM's token endpoint and gets the client's ordinary token set, with no browser
redirect. It is **not** token exchange (§15) and is never routed through it.

```cpp
// 1. A fresh pair per attempt. Give the PROVIDER's SDK `hashed`; keep `raw` for this attempt only.
const axiam::ProviderNonce nonce = axiam::native_nonce();   // no network, no client needed
//    provider_sdk.sign_in(/* nonce = */ nonce.hashed) -> provider_id_token

// 2. Present the provider's token and the RAW nonce. A public client (no secret) is the normal case.
auto client = axiam::Client::builder()
                  .base_url("https://iam.example.com")
                  .tenant_id("22222222-2222-2222-2222-222222222222")
                  .oidc_client_id("my-mobile-app")
                  .build();
const axiam::OidcTokenSet tokens = client.login_with_provider_id_token(
    "corp-google",                                           // provider UUID or slug, sent verbatim
    axiam::Sensitive<std::string>(provider_id_token), nonce.raw,
    {"openid"});                                             // scopes: only what you name
```

- `provider` is the provider's UUID or `provider_slug` and is sent as given (a kind name such as
  `google` works only if the operator chose it as the slug). `nonce` is the **raw** value, never its hash.
- No `openid` is added: the server treats an omitted scope as empty, so pass `openid` to get an ID token.
- **Never retried** (the provider's token is single use): every refusal of it is one
  `OAuthProtocolError` `invalid_grant`, causes are not refined, and a transport failure after the request
  left is a `NetworkError`. Recover with a fresh provider token and a fresh `native_nonce()`.
- Empty `provider`, `id_token` or `nonce` throws `std::invalid_argument` with no request; a slug-only
  client throws `AuthError` (§12.3 rule 4). The ID token and the raw nonce are never logged, stored or put
  in an error. The result is not adopted as the client's own session.

**`idp_hint`** sends the browser straight to one provider instead of the chooser:

```cpp
const auto req = client.oidc_begin(doc, redirect_uri, std::nullopt, std::string("corp-google"));
// ...adds axiam_idp_hint=corp-google, once. With PAR the hint rides the pushed body only:
const auto pushed = client.oidc_par(doc, req, redirect_uri, std::nullopt, std::nullopt,
                                    std::nullopt, std::string("corp-google"));
```

An empty or over-256-byte hint throws `std::invalid_argument`; nothing else is validated.

### Sender-constrained tokens and DPoP (§10.1 rule 9, §21.7.3)

A token carrying a `cnf` claim is **not** a bearer token: it names a key, and
accepting it without proving the caller holds that key converts it straight
back into one. ``axiam::verify_certificate_binding()`` applies §10.1 rule 9.

**This SDK deliberately declines §21.7.2 DPoP proof verification** (recorded in
the contract's §21.9 per-SDK table). Its role here is resource-server-side
validation, and it ships no JOSE implementation covering PS256/ES256/EdDSA that
could verify a proof without adding a dependency this contract does not
otherwise require.

Declining is a supported answer, and §21.7.3 defines it as exactly three
obligations — all three are met here:

1. **`jkt`-bound tokens are rejected**, never accepted as bearer tokens. That
   includes a `cnf` naming **both** a certificate and a DPoP key: two
   constraints is a conjunction, so a token this SDK can only half-check is
   refused outright rather than admitted on the certificate alone. "Check
   whichever we can" would let a caller holding the certificate but not the
   DPoP key through a door the operator bolted twice.
2. **This section says so** — you are reading it.
3. **The negative tests are present**: see ``tests/test_rule9_binding.cpp``.

What declining does *not* mean is shipping a stub that reports "verified". If
your deployment issues DPoP-bound tokens, guard those endpoints with an SDK
whose §21.9 row says it verifies proofs (Rust, Go, Python, TypeScript, …), or
verify the proof ahead of this SDK and pass only the certificate half here.

### §15.7 — external-IdP subject tokens

The same call exchanges a token minted by a **trusted external IdP** — a
partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what the
resolved AXIAM user may actually do. There is no separate operation:

```cpp
axiam::TokenExchangeParams params;
params.subject_token      = axiam::Sensitive<std::string>(partner_token);
params.subject_token_type = axiam::kJwtTokenType;   // required; named, never guessed
params.audience           = "https://orders.internal";

const auto exchanged = client.token_exchange(params);
```

- **`subject_token_type` is yours to state, and is required** (§15.1). The SDK
  never decodes the subject token to pick it, and never overrides what you
  named. There is no default: an empty value throws `AuthError` client-side
  with no wire call, because a default would be the SDK choosing for you. Pass
  `kAccessTokenType` for the same-domain exchange.
- **The actor token is this client's own** (§15.2 rule 9, contract 1.60). Delegation
  (`params.actor_token` set) names the client authenticating the exchange as the
  actor, so the token must have been issued to *that* client — normally its own
  `client_credentials` token. This SDK supplies none; you fetch and pass it:

  ```cpp
  params.actor_token = client.login_client_credentials().access_token;  // same client_id
  const auto delegated = client.token_exchange(params);
  ```

  A token issued to another client, a console sign-in or a service account's token
  is answered `400 invalid_request` ("actor_token was not issued to the exchanging
  client"); it surfaces unchanged as an `OAuthProtocolError`, with exactly one
  request — never retried, never re-sent without the actor token (that would turn a
  delegation into an impersonation).
- **No actor token.** Delegation across a trust boundary is unsupported in v1;
  sending one is `invalid_request`, which the SDK will not work around by
  dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose
  `error_description()` is `the subject token's issuer is not configured for
  token exchange` means *fix the AXIAM trust configuration*. Every other
  `invalid_grant` means *fix your token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the
  partner issuer; never strip it, and never read it as an authorization input.
  It also cannot be exchanged again — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

### Sign-out (§12.7)

```cpp
// No network I/O; `doc` is the discovery document. Empty when it has no end_session_endpoint.
const auto url = axiam::logout_url(doc, tokens.id_token->expose(),
                                   post_logout_redirect_uri, state);  // both optional
// Redirect the browser to *url. Do not log it: it embeds the ID token.
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks
the person "Do you want to sign out?". They may stay signed in, so your
`post_logout_redirect_uri` is not certain to be called.

## §24 WebAuthn / passkeys

The six relying-party wire operations plus [§24.6a](CONTRACT.md)'s JSON bridge.
What is **not** here is §24.6b's linked-API ceremony helper, and the reason is
not effort: a C++ program has no authenticator. There is no platform API to link
on the targets this SDK serves, and §24.6b rule 2 forbids emulating one in
software — a "credential" held in process memory is not a second factor.

That is a statement about convenience, not capability. The bridge is the whole
interface, and it is enough for every integration this SDK actually sees: an
embedded gateway fronting a browser, a native app talking to a C++ service, a
test harness driving a virtual authenticator.

```cpp
const auto challenge = client.webauthn_register_start();   // needs a session

// §24.6a rule 1: the INNER options object. The `publicKey` wrapper belongs to
// the DOM's CredentialCreationOptions; the platform JSON APIs do not want it.
const std::string response =
    your_platform_runs_the_ceremony(challenge.request_json());   // verbatim

const auto credential =
    client.webauthn_register_finish(challenge.state_token, "Ada's laptop", response);
```

**The server owns the options, and the SDK owns nothing (§24.0).** Nothing in
this surface defaults a field, validates one, or re-encodes a buffer. The
challenge is lifted out of the response body as **raw text** rather than as a
`json` node — `nlohmann::json` stores object members in a `std::map`, so a
parse-then-dump round trip comes back *sorted*, and what the caller would hand
the authenticator is no longer what the server sent. The authenticator's response
travels the same way: spliced into the request body as text, never parsed into a
model and printed back out. A signed buffer that makes a round trip through a
JSON model is a signed buffer that can come out different, and the server's
signature check is what notices. The one thing checked client-side is that the
response IS a JSON object, because the SDK will not POST a body it already knows
the server cannot verify.

**Two ceremonies, not one with a flag (§24.2).**
`webauthn_authenticate_start()` is a *second factor*: it continues a login that
answered `mfa_required`, so it requires that login's challenge token.
`webauthn_discoverable_start()` is a *primary factor*: nothing precedes it,
`allowCredentials` comes back empty, and the assertion itself identifies the
user — which is why it is the one WebAuthn endpoint carrying the workspace
explicitly, and why it accepts slugs where the five `/oauth2` operations of §12.1
rule 2 do not. Both `*_finish` calls sign the client in and clear the §17
decision memo (§24.3).

**Two error cases are not the generic §2 mapping (§24.4).** A `403` on
`register/finish` carries the tenant's attestation-policy message, and that
message is surfaced in the thrown `AuthzError` — "authorization denied" tells the
person holding the key nothing they can act on. A `503` on `register/start` is
**not retried**: it means the policy needs FIDO metadata the server cannot reach,
which is a configuration state, not a transient one.

**The failure classification is required even without a ceremony helper**
(§24.6b rule 5). Whatever *did* run the ceremony reports its failure as one
opaque type whose only machine-readable part is a name;
`axiam::webauthn_classify()` translates it once, and never fails — an
unrecognised name, including an empty one, is `WebauthnFailure::kUnknown`. Note
that `kCancelled` covers **both** an explicit refusal and a silent timeout: the
spec deliberately refuses to distinguish them, because telling a website which
one happened leaks whether an authenticator was present. Copy that says "you
cancelled" is wrong half the time it is shown, and
`axiam::webauthn_failure_message()` does not say it.

Worked example: [`examples/webauthn_passkeys.cpp`](examples/webauthn_passkeys.cpp).

### A passkey or security key as the first factor (§24.1, §25.2 rule 2, contract 1.45)

`webauthn_setup_register_start()` / `webauthn_setup_register_finish()` are the
WebAuthn twin of `mfa_setup_enroll()` / `mfa_setup_confirm()` below: reached
when `LoginResult::mfa_setup_required` is set, taking the **same** setup token,
and adopting credentials exactly as `mfa_setup_confirm()` does — because
`finish` **is** the completion of the interrupted login.

```cpp
LoginResult login = client.login(username, password);
if (login.mfa_setup_required) {
    const auto challenge = client.webauthn_setup_register_start(login.setup_token);
    const std::string response = your_platform_runs_the_ceremony(challenge.request_json());
    const LoginResult done = client.webauthn_setup_register_finish(
        login.setup_token, challenge.state_token, "Ada's laptop", response);
    // `done.user` is set and the client is signed in, exactly as if login() had
    // succeeded directly.
}
```

**They take NO session, unlike `register/start` and `register/finish` above.**
The setup token is the only credential and travels in the body; this SDK does
not attach its own session credential to either call even when one is
configured — the setup token adds the account's **first** factor, and a second,
unasked-for credential on the same request is not a convenience. This is the
one place in §24 where "requires a session" and "requires none" are both true
of a `register/*`-shaped pair, and the split follows §24.1's own words for it,
not this SDK's opinion.

Worked example: [`examples/webauthn_passkeys.cpp`](examples/webauthn_passkeys.cpp) (`enrol_first_factor_after_forced_setup`).

## §25 Account lifecycle and MFA enrolment

Ten operations covering voluntary and forced TOTP enrolment, email
verification, the two resends, and the password-reset triple.

**Six of the ten are deliberately unauthenticated.** A user who cannot log in
is the entire audience for a password reset, and a user whose email is unverified
may have no session at all.

```cpp
const auto enrollment = client.mfa_enroll();
render_qr(enrollment.totp_uri.expose());   // BOTH halves are Sensitive
const bool enabled = client.mfa_confirm(code_the_user_typed);
```

**The otpauth URI is the field that actually leaks (§25.3).** It *contains* the
secret, so wrapping `secret_base32` and leaving `totp_uri` a plain string wraps
nothing: the URI is the one you hand to a QR renderer, and therefore the one that
ends up in a log. Both are `Sensitive<std::string>`.

**`mfa_enroll()` does not clear the decision memo (§25.2 rule 3).** The subject
has not changed — offering a factor is a profile action — and discarding a warm
§17 memo over it costs a round trip on every authorization check that follows.
`mfa_setup_confirm()` *does* clear it, because that call **is** the completion of
a login (§25.2 rule 2) and adopts credentials exactly as `login()` does.

**Login has three outcomes now, not two.** `LoginResult` gained
`mfa_setup_required` and `setup_token` — **additive**, because this type is a
flags struct rather than a discriminated union, so an existing caller still
compiles. When the tenant requires MFA and the account has none, the setup token
**is** the credential for `mfa_setup_enroll()` and `mfa_setup_confirm()`; there
is no session yet.

**There is no one-call enrolment helper, and there must not be** (§25.2 rule 4).
The human step in the middle — read the QR code, type six digits — is not
something a helper can wait for.

**Where the tenant goes.** `verify_email`, `resend_verification` and
`confirm_password_reset` take it as a **body** field. These are not `/oauth2`
endpoints, so §12.1 rule 2's query-parameter convention does not reach them, and
putting it in the query earns a `400` that reads exactly like a bad token.

**Password reset discloses nothing (§25.4).** `request_password_reset()` returns
normally whether or not the address exists, and this SDK exposes no way to tell
the two apart. Call `password_reset_context()` before choosing a password path: a
tenant in `opaque_mode: required` refuses a plaintext password, and refuses it
*late* — by which point the user has typed one. A `404` from that call means
unknown, expired **or** already-consumed, deliberately indistinguishable; do not
invent a distinction the server refused to make.

### Two resends, and why neither replaces the other (§25.7)

```cpp
// No session — a sign-up screen. Returns normally whatever happened; that is the point.
client.resend_verification("alice@example.com", tenant_id);

// Signed in — a profile page. Says what happened, and names no address.
try {
    client.resend_own_verification();
} catch (const axiam::AuthzError&) {
    // 409: already verified, or an account state that must not be sent a live token.
} catch (const axiam::NetworkError&) {
    // 429: the daily resend limit.
}
```

They look like one operation and are not. `resend_verification()` takes an
address from an **anonymous** caller, so it must answer identically whether the
address exists, is already verified, or is rate-limited — anything else is an
oracle for which addresses have accounts. `resend_own_verification()` is asked by
a caller already signed in to the account it is asking about, so none of those
outcomes discloses anything it did not bring with it, and this one tells the truth.

**Neither is routed to the other**, in either direction, and this SDK does not
fall back from the authenticated one to the public one on a `409` or a `429`:
that fallback turns both failures back into a silent success and restores the
exact bug §25.7 describes, with an extra round trip. The signed-in one takes
**no address parameter and sends no address field** — a parameter here would let
an authenticated session mail an arbitrary one. With no session it throws
`AuthError` client-side, with no wire call.

Returning means the mail was **enqueued**, not delivered. Delivery is
asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

`UserInfo` gained `organization_level`. It is true when the account that signed
in is an **organization-level** principal — one whose record lives in its
organization's reserved tenant, so its global grants apply in every tenant of
that organization and it can act on a different one by sending
**`X-Axiam-Tenant`** (§5.2 rule 1 — *not* `X-Tenant-ID`, which every request
already carries unconditionally and which the server does not read for this;
see [Acting on another tenant](#acting-on-another-tenant-§52-rule-1-contract-151)
below) on the next request, with no re-login.

```cpp
const auto login = client.login(email, password);
if (login.user && login.user->organization_level) {
    // Offer the tenant selector.
}
```

An ordinary tenant principal is a principal of exactly one tenant; the same
header change produces a `403` for it. The flag is therefore what an application
checks *before* offering a tenant switch, rather than discovering the answer from
a failed request.

It is **derived, never asserted** (§5.2 rule 2): resolved server-side from the
caller's own tenant record, and never sent by this SDK. It is `false` when the
login response omits it — what a server older than contract 1.31 answers — and
`false` when the value is anything but the JSON literal `true`. Both are the safe
direction. The member is appended last and defaulted, so every existing aggregate
initializer of `UserInfo` still compiles.

### Acting on another tenant (§5.2 rule 1, contract 1.51)

```cpp
auto client = Client::builder()
                  .base_url("https://iam.example.com")
                  .tenant_id(org_scope_tenant_id)
                  .org_slug("globex")                    // §5.1: a password sign-in needs it
                  .with_acting_tenant(other_tenant_id)   // sent from the first request
                  .build();
client.login("root@example.com", password);

// Or, on an existing client, once a login has reported organization_level:
client.acting_tenant(other_tenant_id);   // throws NetworkError if not a UUID,
                                          // AuthzError if the gate refuses it
client.management().groups().list();     // X-Axiam-Tenant: <other_tenant_id>
client.clear_acting_tenant();             // back to sending no header at all
```

`with_acting_tenant()` (builder) and `acting_tenant()` / `clear_acting_tenant()`
(on an existing client) are new in contract 1.51.

**Form (CONTRACT 1.52 N5.2 (C-12)).** The on-client form changes the client
**in place** — it returns `Client&` (a reference to `*this`), not a new
handle — and every other `Client` value sharing the same underlying session
(for instance one obtained from `login_async()`'s internal re-wrap, or any
handle constructed over the same session) sees the change too: the acting
tenant, like the rest of a client's session state, lives on the session
itself, not on the individual `Client` object. `logout()` does **not**
clear it — an acting tenant set before `logout()` is still set, and still
sent, after a later `login()` on the same client, until `clear_acting_tenant()`
or another `acting_tenant()` call changes it.

`X-Axiam-Tenant` is sent on
**every** `/api/v1` REST call this client makes from here — management,
`check_access`/`batch_check`, `login`, `refresh`, `logout`, and every
self-service and WebAuthn POST alike (§5.2.2 rule 4: the header is never
withheld from those) — and on **none** of them when unset, byte-for-byte what
every request sent before 1.51. `X-Tenant-ID` and any `{tenant_id}` path
segment are unaffected either way (§27.4 rule 3) — the two mechanisms are
read by different parts of the server and this SDK does not couple them.

- **The value must be a UUID**, checked client-side (`NetworkError`, zero wire
  calls) on both forms: the server silently ignores a value that does not
  parse and acts on the caller's own tenant instead, so a helper that forwarded
  a slug would report success about the *wrong* tenant.
- **Gating, on the on-client form only** (the builder form precedes any login
  and cannot gate — the server's `403` is the answer for a principal that
  turns out not to be organization-level). Once a session-establishing call has
  reported a `LoginUserInfo`, `acting_tenant()` refuses client-side
  (`AuthzError`, zero wire calls) unless `organization_level` is `true`, and
  refuses a tenant outside `reachable_tenant_ids` when that field is present
  (§5.2.3 rule 4), **comparing as UUIDs, never as case-sensitive strings**
  (CONTRACT 1.52 N5.6 (C-12)): a `reachable_tenant_ids` entry and an
  `acting_tenant()` argument that spell the same tenant in different hex
  case are still the same tenant. What reaches the wire is the caller's own
  spelling, unchanged — the case-insensitive comparison decides only
  whether the gate refuses, never what the header carries. A client holding
  **no** login result — never logged in, or the most recent
  session-establishing call reported none — has nothing to gate on, so it
  sends the header and lets the server's `403` decide.
- **Which calls reset that gate to "no login result".** Every call that
  completes a *new* session resets it to exactly what THAT response reported:
  `login`, `login_opaque`, `verify_mfa`, `mfa_setup_confirm` and the WebAuthn
  passkey/security-key setup completion all carry the flag when their own
  response does. The WebAuthn *authenticate* ceremony, `authenticate_device()`,
  and all three SSO/federation completions (`sso_complete`,
  `sso_complete_oauth2`, `sso_complete_handoff`) carry **no** `LoginUserInfo` at
  all and always reset to unknown — never to "not organization-level". So does
  `logout()`. A restricted (`organization_level: false`) principal that then
  completes one of those never stays stuck refusing on its *previous* report.
- **Scoped across `Client::Impl`, not per call.** Every `Client` copy built
  from the same `builder().build()` call shares one `X-Axiam-Tenant` value,
  exactly as every copy already shares one cookie jar, one CSRF token and one
  `X-Tenant-ID`. This is a deliberate difference from the reference Rust SDK,
  whose `acting_tenant()` returns a *new handle* scoped independently so two
  concurrent tasks acting on two tenants over one session cannot clobber each
  other's header — a property this SDK's `Client` does not offer for any of
  its other session state either. A caller running two tasks against two
  tenants wants two `Client` values from two separate `build()` calls (or one
  `with_acting_tenant()` each), not two copies of one fighting over this field.
- **The §17 decision memo is keyed on the acting tenant** (a fifth, optional
  component of the memo key): the server can answer `check_access` differently
  per tenant, and two tenants asking the same question through one session
  must not share a cached answer.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every
deployment — so signing in as an organization-level principal needs no new
surface, only the ordinary builder:

```cpp
Client c = Client::builder()
               .base_url("https://iam.example.com")
               .tenant_slug("organization")
               .org_slug("globex")
               .build();
c.login("root@example.com", password);
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the
`X-Tenant-ID` header of every request after the login, so the client needs one
either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can
carry one, so `tenant_slug: ""` resolves nothing — and on
`/auth/opaque/login/start` it fails on the workspace *before* the tenant's
OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here" never
arrives and this SDK has no fallback to take. Sign-in then fails even against a
tenant with OPAQUE disabled.

`build()` refuses a blank `tenant_slug`, `tenant_id` or `org_slug`. The §5 check
above is not enough on its own: an engaged `std::optional<std::string>` holding
`""` satisfies `has_value()`, so it passed, and the empty slug reached the wire.

Worked example: [`examples/account_lifecycle.cpp`](examples/account_lifecycle.cpp).

### The second factor (contract 1.77)

An account with an authenticator app, a passkey or a security key proves it for
each change of its sign-in factors. Without the proof the call throws
`SecondFactorRequired`; the sign-in stands and nothing was spent.

```cpp
try {
    client.mfa_confirm(new_code, current_password);
} catch (const axiam::SecondFactorRequired&) {
    client.mfa_confirm(new_code, current_password, std::nullopt,
                       axiam::SecondFactorProof::totp(axiam::Sensitive<std::string>(old_code)));
}
```

With a passkey, call `webauthn_step_up_start()`, run the ceremony, and pass
`SecondFactorProof::webauthn(challenge.state_token, response_json)`. An account
without a password sends `step_up_token` in place of `current_password`.

## §26 Pushed Authorization Requests (RFC 9126)

PAR moves the authorization request off the browser. Instead of putting `scope`,
`redirect_uri`, `state` and the PKCE challenge into a URL the user agent carries,
the client POSTs them straight to AXIAM over an authenticated back channel and
puts an opaque handle in the redirect. What travels through the browser is then a
random string that cannot be edited into meaning something else. **Required for a
FAPI 2.0 client**: `profile: "fapi2"` refuses a registration that does not set
`require_par` (§21.1).

```cpp
const auto doc = client.oidc_discover();
if (!doc.pushed_authorization_request_endpoint) { /* this server has no PAR */ }

const auto request = client.oidc_begin(doc, redirect_uri, "openid profile");
const auto pushed  = client.oidc_par(doc, request, redirect_uri, "openid profile");
// pushed.url carries exactly client_id, request_uri and the routing-only
// tenant_id this push was made under.
```

**The server answers `201`, not `200`.** RFC 9126 §2.2 specifies Created, and a
success predicate written `== 200` treats every successful push as a failure
while passing every other check.

**The redirect carries no inline authorization parameter (§26.2 rule 2)** —
`client_id`, `request_uri` and the routing-only `tenant_id`, and nothing else.
AXIAM refuses a request
that mixes a `request_uri` with inline authorization parameters rather than
merging them, because merging is where parameter confusion lives: an attacker
supplies the inline value they want and lets the pushed copy satisfy whichever
check reads the other one. Re-adding `scope` "for compatibility" restores the
attack — which is why every other query the *discovered* authorization endpoint
already carried is dropped here rather than merged.

`tenant_id` is the exception, and only since contract 1.42 started publishing it
on `authorization_endpoint`. It is routing rather than an RFC 6749 §4.1.1
authorization parameter — it selects which tenant's authorization server answers
at all — so the pushed request holds no counterpart for it to be confused with,
and a browser arriving with no session has no tenant of its own. Dropping it
turns a correctly pushed request into a 401.

The value sent is the tenant the push was **resolved** against, not whatever the
document carried. `oidc_discover()` names no tenant, so a multi-tenant
deployment with no `oauth2_default_tenant_id` serves a document with none — and
a `request_uri` is valid for exactly the tenant that minted it, so the two must
not be allowed to differ.

**`dpop_jkt`, caller-supplied (contract 1.42, RFC 9449 §10.1).** `oidc_par()`
takes an optional sixth argument and sends it on the push only when set:

```cpp
client.oidc_par(doc, request, redirect_uri, "openid profile", std::nullopt,
                my_jwk_thumbprint);   // base64url SHA-256 of YOUR key
```

[`CONTRACT.md` §21.9](CONTRACT.md) records this SDK as generating no DPoP proofs
and declining §21.7.2 verification, so the thumbprint is yours to compute —
accepting it here is what lets an application that does DPoP itself use PAR.
Passing it does not make this SDK a DPoP client.

**`request_uri` is not something you can push.** RFC 9126 §2.1 makes it the one
authorization parameter a client MUST NOT push; the server models it so it can
*refuse* it. A client able to send it is a client able to chain one pushed
request into another, so this SDK exposes no way to — as do none of the other
nine optional parameters contract 1.42 added to the schema.

**One generator, not two (§26.2 rule 1).** The push sends the `state`, `nonce`
and PKCE pair `oidc_begin()` produced, and hands them back out on the result so
the caller has one object to persist. Two sources for those values are two things
that can disagree, and when they do the failure surfaces at the exchange as an
opaque `invalid_grant` a long way from the code that caused it.

**Never retried (§26.2 rule 4).** It is a POST that creates server state, so it
falls outside §16.2's read-only eligibility exactly as `oidc_exchange` does. The
safe recovery is a fresh push: one round trip, and it cannot double-consume
anything. The `request_uri` is single-use, short-lived (`expires_in` is not
advisory) and `Sensitive` — between the push and the redirect it is a bearer
handle to a fully-formed authorization request.

**Never synthesised.** A server that does not advertise
`pushed_authorization_request_endpoint` does not have it; `oidc_par()` throws
`AuthError` client-side with no wire call rather than guessing `/oauth2/par` and
producing a 404 that reads like a broken request.

Worked example: [`examples/par_login.cpp`](examples/par_login.cpp).

## §22 Reactors — the protocol core over your own transport

A **reactor** is an external service AXIAM consults synchronously at five points
in its own flows: it may veto a login, enrich a token, or adjust a user before
creation. This SDK ships §22.1–§22.8 and §22.14 in full — the §8 v2 verification
set on the event, the canonical serialization and MAC in both directions, the
§22.5 registry and its allow-lists, §22.8's strictest-wins default, the runtime,
and the declarative binder.

**What it does not ship is a connection.** §22.11 defers the transport, and only
the transport:

> the convenience that genuinely needed a vendored dependency was the
> **connection**, and the runtime around it needed none.

Until contract 1.28 this SDK shipped nothing from §22 at all while the section
still bound an integrator to §22.1–§22.8. The half deferred for want of a
*dependency* was the transport; the half every integrator was left to hand-roll
from prose was the **protocol** — v2 HMAC over a canonical serialization with a
`null` signature placeholder, freshness in both directions, nonce and correlation
binding, the per-event allow-lists. That is the half with the sharp edges, none
of them AMQP-shaped, and asking every integrator to reimplement it is how a
signing bug ships.

```cpp
// §8b rules 1–5, BEFORE anything opens a socket. A public, tested function
// rather than a doc comment — §22.11 rule 3.
const auto endpoint = axiam::amqps_endpoint(broker_url, ca_pem);

// §22.14: one handler per event. An unregistered name is refused AT BIND TIME.
axiam::ReactorRouter router;
router.on(axiam::kReactorEventLoginPostAuth, [](const axiam::ReactorEvent& e) -> axiam::ReactorAnswer {
    return suspicious(e.payload_json) ? axiam::ReactorDecision::allow_with_step_up()
                                      : axiam::ReactorDecision::allow();
});

axiam::ReactorConfig config{tenant_id, reactor_id, axiam::Sensitive<std::string>(subkey)};
axiam::reactor_serve(config, your_transport, router.build());
```

**The transport interface has exactly two capabilities** (§22.11 rule 1): take
the next delivery, and publish a reply to a named destination. It is not wider
than that on purpose — an interface that also exposed declare, bind or queue-name
derivation would hand you the tools §22.1 forbids using. A reactor that can bind
is a reactor that can bind itself to `*.token.pre_issue` and read another
tenant's issuance events.

**Limits and survival** (§22.2, §22.3, §22.10, contract 1.77). A body of more than
1,048,576 bytes or nested more than 128 deep is refused before anything reads it; the
MAC is computed over the bytes **as received**, so a body must end in
`,"hmac_signature":"<64 hex>"}`, and it is decoded once, after the MAC has passed. No
delivery ends the consumer loop. A handler has the event's `timeout_ms`: it runs on a
thread of its own, and because C++ cannot stop a thread an overdue one runs on, its
result dropped. **What a handler captures must stay alive until it ends**, even after
`reactor_serve()` has returned; with 64 overdue handlers running, no further event is
dispatched. Every dropped delivery is reported in one fixed line, to
`ReactorConfig::on_warning` or to `std::clog`.

**Settle each delivery in your transport.** The runtime is done with one when it asks
for the next (or returns): acknowledge it, or reject it without requeue, once.

**Your `grant.pre_assign` handler must read `grantee_kind` and deny a value it does not
know** (§22.5): AXIAM 1.10.0 asks about seven more kinds of change. The sample in
`examples/reactor/` does so.

**It fails closed on its own errors** (§22.10 rule 2). A handler that throws, a
body it cannot verify, or a window that has closed all produce **no reply**, and
the registration's `failure_policy` decides. A runtime that answered `allow` for a
handler that crashed would have overridden the operator's `fail_closed` setting
from inside the library — which is exactly the defect §22.14 exists to keep out
of *user* code too, where a `default:` arm returning `allow()` does the same thing
from a file nobody reads. An unbound event abstains.

**It does not filter a patch** (§22.4 rule 1). One forbidden key rejects the
whole patch server-side, including the fields that would have been fine — and
dropping the offender to rescue the rest would leave the author believing a field
was set when it was dropped. `reactor_patch_field_allowed()` will *tell* you what
the registry admits; nothing in this SDK calls it to prune anything.

**The three hot-path decision operations are not hookable** (§22.7), and they
appear in no constant here. A reactor round trip is milliseconds; the check path's
budget is microseconds. An application needing external input on an authorization
decision writes a **deny grant**, which the engine evaluates in the hot path at
hot-path cost.

Correctness is not asserted against this implementation's own opinion: the suite
runs the committed **§22.13 reference vectors**, generated by the server's own
sign path, in both directions. Worked example, including a transport skeleton:
[`examples/reactor/`](examples/reactor/README.md).

## §27 Management API

Three operations need no session: `platform().health()`, `platform().ready()` and
`privacy().cancel_delete()`, so the owner of an account marked for deletion, who cannot sign in,
can cancel it. Without a session they are sent with no credential.

218 operations across 30 namespaces, reached through namespace handles that sit
directly on the client — the form §27.3's C++ row specifies:

```cpp
#include "axiam/management.hpp"   // opt-in; the umbrella header does not pull it in

auto page = client.roles().list();
std::cout << page.size() << " on this page, " << page.total << " in the tenant\n";

axiam::management::CreateRoleRequest req;
req.name = "editor";
req.description = "Read and write documents";
req.is_global = false;
const auto role = client.roles().create(req);

// Or reach the same 29 handles behind one accessor (§27.2 rule 4), which reads
// better where a call site is already dense with §1 operations:
auto mgmt = client.management();
const auto same = mgmt.roles().list();
```

The two forms are **equivalent** — rule 4 requires it, the direct accessors
forward to `management()` so it is structural rather than a promise, and the
suite asserts it per namespace by comparing the method and path each actually
puts on the wire.

Everything below the handles is **generated** from the vendored
`management-registry.json` and `openapi.json` by
[`scripts/gen_management.py`](scripts/gen_management.py), and the output is
committed so building this library needs no code-generation step and no Python.
CI re-runs the generator with `--check` and fails on any drift, which is what
makes committed generated code trustworthy rather than merely convenient.

**It sits on the SDK's existing request path** (§27.8), not beside it. Every
operation inherits §5's tenant/org headers, §6's TLS floor, §9's single-flight
refresh, §16's retry policy and §19's telemetry by construction. An SDK whose
management layer opened its own connection would have 218 endpoints outside its
own refresh guard; the suite asserts against that by driving the fake transport
at the bottom of a real client, so a §27.8 violation fails the tests rather than
passing them.

### The four rules worth knowing before you write against it

**Paging does not lie (§27.4 rule 4).** `Page<T>::total` is the server's count
across every page; `size()` is how many are in your hand. They are separate
members and neither is derived from the other, because deriving one from the
other is how a management tool silently reports the first fifty of four hundred
rows. Auto-paging stops on an **empty** page, never a short one — a server may
return fewer rows than asked for and still have more. A bare JSON array response
is not a page and is never modelled as one; those operations return
`std::vector`.

**Searching a list (§27.4 rule 4).** All 27 paginated operations take an
optional free-text term, matched case-insensitively by the **server** against the
identifying fields of whatever is being listed — a name or username, plus the
record id, so a UUID pasted out of a log line finds its row. `total` then counts
*matches*, not rows.

```cpp
axiam::management::PageRequest page;
page.search = "ada";
const auto matches = client.users().list(page);

for (auto req = page; ; ) {              // the whole walk stays filtered
    const auto batch = client.users().list(req);
    if (batch.empty()) break;
    // ...
    req = batch.next_request();          // offset + rows received; carries the term
    if (req.offset >= batch.total) break;  // some lists ignore the offset
}
```

The term lives on `PageRequest`, beside `offset` and `limit`, rather than as an
extra argument on twenty `list` methods. That is what makes the walk above work
at all: an argument has nowhere to live between one request and the next, so a
walk built on one would return the matches followed by the unfiltered tail.

An empty or all-whitespace term is the **same request** as none: no `search`
parameter is sent at all — a search box that fires on every keystroke sends one
the moment it is cleared, and "rows containing the empty string" is a different
question from "all rows". `PageRequest::normalize_search()` is that
normalisation, exposed because it is the one piece a caller can observe going
wrong. The term is trimmed but never **truncated**: the server caps its length,
and a client-side cap the server would not have applied is a silently different
query.

**Enums are open (§27.11 rule 1).** Every generated enum carries a trailing
`Unknown` enumerator, and `*_from_wire()` returns it for a value this SDK's copy
of the spec does not list rather than throwing. Throwing failed the *whole*
response, so one field of one record would take down the page it arrived on —
including the records the caller did ask for.

It is never mapped to one of the **known** enumerators: reading a new value as
whichever enumerator happens to be first turns a new server state into a wrong
one, and on this surface these values gate access. `to_wire(Unknown)` is the
empty string, for display only: **`Unknown` is never sent** — a request carrying it
is refused locally with `std::invalid_argument` (the SDK's validation error, never a
bare `NetworkError`), before any request, rather than written as `""` for the server
to refuse (contract 1.59 and 1.60, §34.2 P12.2). **A `switch` over one of
these enums needs an `Unknown` arm:**

```cpp
switch (*tenant.kind) {
    case TenantKind::Organization: /* the organization's own scope */ break;
    case TenantKind::Standard:     /* an ordinary tenant */          break;
    case TenantKind::Unknown:      /* a kind this SDK predates */    break;
}
```

`Certificate::bound_service_account_id` is a **projection**, not a member of the
certificate: the server resolves it for a whole page in one query, so
`certificates().list()` populates it and `certificates().get(id)` leaves it
empty. Empty there means "this read does not carry it", not "there is nothing
bound" — the SDK does not issue a second request to fill it in, because a `get`
that silently costs two round trips is the behaviour §27.4 rule 3 forbids for
slug resolution, for the same reason (§27.11 rule 4).

**Re-scoping returns a new handle (§27.4 rule 3).** `in_org()` and
`for_tenant()` hand back a fresh handle rather than repointing the one you called
them on. On a read surface that mistake reads the wrong tenant; on this one it
*writes* to it.

**Sparse means absent, not null (§27.4 rule 5).** An update model's optional
members are omitted from the body when unset, so a field you did not touch keeps
whatever the server holds. Replacement models require every field. They are
distinct types, so the two cannot be confused by accident.

**The error map is not where you would guess (§27.4 rule 7).**

| Status | Type | Parent | Why |
|--------|------|--------|-----|
| 404 | `NotFoundError` | `AuthzError` | AXIAM answers 404 for an object in another tenant *precisely so* a probing caller cannot tell "does not exist" from "exists, not yours". Classifying it as an authorization outcome keeps the SDK from re-drawing a line the server deliberately refused to draw. |
| 409 | `ConflictError` | `AuthzError` | §2 already mapped 409 there; rule 7 keeps that mapping rather than moving it. |
| 400, 422 | `ValidationError` | `NetworkError` | Inherited from §2's 400 row. §16 retries `NetworkError`, so this type is explicitly excluded from retry — a body the server has already rejected does not get sent three times. |

Catch order matters: a `catch (const AuthzError&)` placed first swallows the
first two.

### One-time secrets (§27.5)

`ServiceAccountCreatedResponse::client_secret`, `RotateSecretResponse`,
`GeneratedCertificate::private_key_pem` and the rest are `Sensitive<T>`. They
render **redacted** everywhere — every stream insertion, every log line — and
still reach the wire. Getting the bytes out is deliberate and narrow:
`Sensitive<T>::expose()`, the single public accessor (§7 rule 3), at the one point of
use. The server returns them once
and stores nothing, so if you do not persist one when it goes past, nobody can
recover it.

### The two exports (§27.8 "Raw bodies")

`privacy().download_export()` and `tenants().export_audit()` return the response body byte for
byte in a `std::string`: the personal export (JSON) and the tenant's audit trail (NDJSON). Both
hold personal data.

```cpp
// The download link works once: it is never retried. Store the result; if the answer was lost,
// request a new export.
const std::string personal = client.management().privacy().download_export(token);
std::ofstream("export.json", std::ios::binary) << personal;

// The whole trail is held in memory; for a very large one, make the request yourself and
// stream it to disk.
const std::string trail = client.management().tenants().export_audit(tenant_id);
std::ofstream("audit.ndjson", std::ios::binary) << trail;
```

The request timeout covers the transfer, so a large export can need a longer one
(`request_timeout()` on the builder).

A transport of your own should send a request with `single_use` set on a fresh connection.

### Declarative manifests (§27.6/§27.7)

The imperative surface is fine for one change and a poor way to describe a
*tenant*. A manifest is re-runnable by construction:

```cpp
#include "axiam/management_manifest.hpp"

const auto manifest = AXIAM_MANIFEST(
    AXIAM_RESOURCE(.key = "root", .name = "documents", .resource_type = "folder"),
    AXIAM_PERMISSION(.key = "read", .name = "documents:read", .action = "read"),
    AXIAM_ROLE(.key = "editor", .name = "editor", .description = "Edits documents"),
    AXIAM_GROUP(.key = "editors", .name = "editors", .depends_on = "editor"));

auto manifests = client.management().manifest();

const auto plan = manifests.plan(manifest);   // reads only; safe against production
if (!plan.converged()) {
    const auto report = manifests.apply(manifest);
    for (const auto& line : report.describe()) std::cout << line << "\n";
}
```

`AXIAM_MANIFEST(...)` and its four entity macros are §27.7's C++ form —
designated-initializer aggregate specs over `ManifestEntity`, which is a plain
aggregate with a default for every member. They are sugar: a manifest built this
way and one deserialized from a config file are the same value and go through the
same `plan`/`apply`. A declarative form that talked to the network itself would be
a second implementation of §27.6, and the two would disagree.

Four properties, all load-bearing:

- **`plan()` writes nothing.** Safe in CI, safe on a schedule, safe against a
  live tenant.
- **`apply()` stops at the first failure and does not roll back.** The
  `ApplyReport` names what landed, what failed and what was never attempted, so a
  partial apply is a state you resume from. An automatic rollback would fire a
  second wave of writes at the moment the server is telling you something is
  wrong.
- **Ordering is derived, not declared** — by kind, then dependency, then key. The
  final tie-break on key is what makes a plan stable across runs, and therefore
  readable as a diff.
- **Omission never deletes an object.** The one thing `apply` takes away is a role
  assignment on a scope a subject's `roles[]` does not list, for a role it does name
  (see "One role on several scopes" below). Run `plan` first.

Incoherence is refused *before the first request*: a duplicate key, a
`depends_on` naming nothing, a dependency cycle, a stated `resource_type` left
empty (see below), a resource-scoped role binding naming an undeclared role or
resource, one role bound twice to one subject on the same scope, a global role bound with
`inherit: false`, or a **plain** (no-`resource`) binding that states
`inherit: false` (CONTRACT 1.52 N6.2 (C-12): `inherit: false` narrows a
binding to a resource, and a plain binding names none) all throw
`ManifestError` from `validate()`, which `plan()` calls itself. Discovering
that halfway through, with no rollback, is strictly worse.

**A resource is identified by its name and its parent** (§27.6 rule 2). `depends_on` naming
another declared resource is the parent; without it the resource is a root, and a resource of the
same name further down the tree is not matched. Two resources of one name under one parent are
refused, on the server by `plan` and in the manifest by `validate()`.

**A resource's `resource_type` is stated, or the manifest is refused —
never silently `"folder"`.** `CreateResourceRequest.resource_type` is required
by the server's schema, so a manifest entity that leaves it empty is refused
client-side rather than guessed on the caller's behalf.

**A nested resource's `parent_id` reaches the wire.** `depends_on` on a
`Resource` entity both orders it after its parent (as it always did) and, since
contract 1.51's fix, resolves the parent's server id onto `parent_id` — a
manifest describing a tree now creates one, not a flat list.

**§27.6.1 (contract 1.51) — the three additions, at the tier this SDK ships:**

```cpp
ManifestEntity docs;
docs.kind = ManifestKind::Resource;
docs.key = "docs"; docs.name = "documents"; docs.resource_type = "folder";
docs.metadata_json = R"({"owner":"platform-team"})";  // JSON text; whole-object drift

ManifestEntity editors;
editors.kind = ManifestKind::Group;
editors.key = "editors"; editors.name = "editors";
editors.roles = {
    {"editor_role", "docs", std::nullopt},                     // on the resource `docs`
    {"editor_role", "reports", false},                         // and on `reports` alone
};

ManifestEntity device;
device.kind = ManifestKind::ServiceAccount;
device.key = "device"; device.name = "device-fleet";
device.roles = {{"editor_role", std::nullopt, std::nullopt}};
```

- **`resources[].metadata`** — `metadata_json`, JSON text, sent on `Create` and,
  when stated, on `Update`; drift is whole-object JSON value equality, never a
  key-by-key merge.
- **The two-shape role binding**, on `Group` and `ServiceAccount` alike: a bare
  role key, or `{role, resource, inherit}`. `inherit` defaults to `true`, and a
  manifest MAY state it explicitly — that is a valid, inheritable binding,
  planned exactly like one that omits the field. What never happens is putting
  `inherit: true` on the wire: only an engaged `false` ever reaches
  `assign_to_*`'s body, so an inheritable binding's body stays byte-for-byte
  what it was before 1.51, whether the manifest stated `true` or said nothing.
- **One role on several scopes (contract 1.75).** A binding's natural key is
  `(subject, role, resource)`; a tenant-wide assignment is a scope of its own, so one role
  may be listed once plain and once per resource. For each role a subject's `roles[]` names,
  the list is **complete**, and `plan` shows one entry per scope (`PlannedChange::binding`):

  | Scope | Plan entry | What `apply` does |
  |---|---|---|
  | listed and held, same `inherit` | `Unchanged` | nothing |
  | listed and held, other `inherit` | `Update` | unassign, then assign |
  | listed, not held | `Create` | assign |
  | held, not listed | `Remove` | unassign that scope |

  **`apply` therefore removes assignments the manifest does not list for a role it names,
  hand-made ones included: run `plan` first.** A role the list does not name, and every role
  of a subject whose list is empty, is left alone. Within one subject and role the order is
  `Create`s, `Update`s, `Remove`s (tenant-wide first, then by resource id), so moving a role
  assigns the new scope before it removes the old one; a refused `Create` removes nothing, and
  a refused `Remove` stops the run and says which assignment remains. An `Update` whose assign
  fails restores the previous assignment and reports both outcomes
  (`ApplyReport::restore_attempted`, `restore_succeeded`, `restore_error`, `failed_binding`).
  A `404` on an unassign means the assignment is already gone (AXIAM 1.8.0 or later answers it for a
  scope the subject does not hold the role on): `apply` counts it as removed and goes on, and
  restores nothing it did not remove. The response does not tell an unknown role or subject apart
  from that, and none of them leaves anything to remove. Other errors are reported as before, and a
  direct `unassign_from_*` call still throws `NotFoundError`.
  Only a change of `inherit` alone, on the same scope, unassigns before it assigns. **If the
  process ends between the two calls, the subject holds neither binding until the next `apply`.**
  If the role has a `deny` grant, losing it for that time widens the subject's access.
  **Never run two `plan` / `apply` calls at once on one client, or against one tenant** (§27.6.1);
  the SDK does not make them wait for each other. The second can read the gap of that change and
  plan a `Create` without the binding's `tenant_scope`, which widens the role. For the same reason,
  after a change whose assign and restore both failed, run `plan` and look before you apply again.
  A manifest does not state `tenant_scope`: an `Update` keeps the assignment's own, and a
  `Create` for a subject that already holds the role copies theirs when they all agree and
  refuses (`ManifestError`, before any write) when they differ. A `Create` for a subject that
  does not hold the role sends none, which in an organization's scope reaches every tenant of
  the organization. `plan` also refuses a binding on a resource name two resources share, and
  and two entries of one kind (permission, role, group or service account) with one name are
  refused by `validate`, naming both keys.
  **Needs AXIAM 1.8.0 or later** to move a role or add a second
  scope: an older one answers the `Create` with `409` and `apply` stops there, leaving the
  old assignment in place.
- **`service_accounts`** — reconciled by `name`, which the server does not
  enforce unique: `plan()` fails, before any write, when a stated name matches
  more than one existing account. `Create`'s one-time `client_secret` is on
  `PlannedChange::service_account_secret` (`Sensitive<T>`), returned even when
  a later action of the same `apply` fails; `Update` reconciles only
  `description`, and nothing is ever rotated to reconcile.

**This SDK ships the flat-entity tier** (§27.10): no `users`, no `scopes`, and
no role → permission grant reconciliation. `resources`, `permissions`, `roles`,
`groups`, (since contract 1.51) `service_accounts` and (since contract 1.62) `network`
are covered; a manifest
needing a user or a scope, or needing to reconcile which permissions a role
grants, still uses the imperative surface for that piece. `webhooks` is also
unimplemented in the manifest, per §27.6's own note that no consumer has
asked for it.

### Network segments and reply profiles (§36)

`client.network()` administers a tenant's RADIUS placement: a **segment** (a node of the reserved
`/network` subtree — kind, VLAN, a `Filter-Id` envelope, a rank), the **reply profile** each owns, and
the tenant's `Session-Timeout` cap. Twelve operations; the namespace is human-only (a service-account
token meets `401`); FreeRADIUS's decision route is not here (§36.11) — an SDK never asks for a placement.

```cpp
using namespace axiam::management;
auto net = client.network();

CreateNetworkSegmentRequest seg;
seg.kind = NetworkSegmentKind::Access;
seg.site_key = "default"; seg.name = "staff"; seg.vlan_id = 110; seg.rank = 1;
seg.filter_ids = std::vector<std::string>{"staff-filter"};
const auto created = net.create_segment(seg);               // version 1

NetworkReplyProfileInput profile;
profile.session_timeout_secs = 3600;
profile.filter_id = "staff-filter";
net.create_profile({profile, created.id, created.version});  // segment_version: as read

// Every write names the version it read, exactly -- a stale one is a 409 and writes nothing:
try {
    net.replace_segment(created.id, ReplaceNetworkSegmentRequest(created.version, 120, {"staff-filter"}, true));
} catch (const axiam::management::ConflictError& e) {
    if (e.reason_code() == "stale_version") { /* read again, decide again */ }
}
net.delete_segment(created.id, created.version);             // ?version= is required
```

- **Versions are the caller's.** `replace_*` and `delete_*` take the `version` you read; the SDK never
  re-reads and retries on a `409`, because a `409` means another administrator wrote. A profile write
  also carries `segment_version`. The seven writes are never retried; the five reads are.
- **`ConflictError::reason_code()`** names which conflict — `stale_version`, `strands_profile`,
  `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`, `duplicate_rank`, `profile_exists`,
  `other` — and is open: an unknown value comes back verbatim. Branch on it, never on `what()`.
- **A read of a profile is the effective one** (§36.3 rule 6): `session_timeout_secs` is lowered to the
  tenant's current cap and `session_timeout_clamped` says so. Writing a clamped profile back stores the
  clamped value; to restore the stored one, raise the cap first (`replace_policy`) and leave the profile
  alone.
- **The three `Replace*` bodies cannot be built without their required members** (constructor
  arguments, no default constructor); an unset `rank`, `idle_timeout_secs`, `filter_id` or
  `service_type` is absent from the body, never `null`, and a profile has no VLAN member.
- **`site` travels with the page** (§36.8 test 4): `PageRequest::site` is carried by `next()` like `search`,
  so `list_segments(page.next_request())` keeps the filter. A `site` argument to the call wins and is what
  the returned `Page::request` records.

**In a manifest (§27.6.2).** `network` is a manifest namespace: the tenant's cap, its segments and their
profiles, reconciled like every other kind.

```cpp
ManifestEntity cap;   cap.kind = ManifestKind::NetworkPolicy;  cap.key = "cap";
cap.network_policy = ManifestNetworkPolicy{7200};

ManifestEntity staff; staff.kind = ManifestKind::NetworkSegment; staff.key = "staff";
staff.network_segment = ManifestNetworkSegment{.site = "default", .kind = "access", .name = "staff",
                                               .vlan_id = 110, .rank = 1};

ManifestEntity staff_profile; staff_profile.kind = ManifestKind::NetworkProfile; staff_profile.key = "staff-profile";
staff_profile.network_profile = ManifestNetworkProfile{.segment = "staff", .session_timeout_secs = 3600};
staff_profile.network_profile->idle_timeout_secs = stated_none<std::int64_t>();   // left out of the body
```

A segment's natural key is **site + kind + name, `kind` being the wire spelling** (`access` or
`quarantine`; the SDK has no `zones` spelling), a profile's is its segment, and the policy is a singleton.
The order is the policy, then the segments, then the profiles (a profile follows its segment). A
duplicate natural key, a second profile for one segment, a second policy, a `segment` that names none, and
a segment listing one Filter-Id twice are `ManifestError`s before any request. `filter_ids` is compared as
a **set** (a reorder is `Unchanged`) and written in the order stated. Every stated member is judged on the
value **as read** — for a profile, the effective one — so a `session_timeout_secs` above the tenant cap is
an `Update` that `apply` sends and the server refuses with `403`: reported as the action's failure
(`ApplyReport::failed`, `failure` carrying the server's message), `apply` stops and nothing is retried or
lowered by the SDK. An `Update` is the full replacement body built from the read (every unstated member
carried, a member stated with `stated_none<T>()` left out) at the `version` `plan` read; a profile's
`segment_version` is the response of the segment write earlier in the same `apply`. A `409` makes one
request, stops the `apply` and is on `ApplyReport::failed_reason_code`; run `apply` again to recover. As
for every kind, this SDK's manifest never deletes, so there is no `network` pruning.

### Worked examples

- [`examples/management_basics.cpp`](examples/management_basics.cpp) — paging,
  per-call scope, a sparse update, and the three error sub-types.
- [`examples/management_manifest.cpp`](examples/management_manifest.cpp) — plan
  and apply over a manifest built with the `AXIAM_MANIFEST` form.
- [`examples/device_mtls_provisioning.cpp`](examples/device_mtls_provisioning.cpp)
  — the flow the certificate namespaces exist for, end to end: create a service
  account, issue a device certificate from the tenant signing CA, bind it, mark
  the CA an mTLS trust anchor, then authenticate as the device over §6.1 mTLS
  with a second client. This is the one place a §27.5 one-time secret has to be
  caught as it goes past.

## §28 MCP Resource-Server Helpers (RFC 9728 + RFC 6750)

This is the **resource-server** half of the Model Context Protocol
authorization handshake: publishing the RFC 9728 document that names the
authorization server guarding an MCP server, and emitting the
`WWW-Authenticate` challenge that starts a client's discovery. AXIAM is the
authorization server and implements none of this; the *client* half — parsing
a challenge, fetching a document, deciding whether to trust the authorization
server it names — is deliberately not shipped, for the same reason §20.3
(the "UMA 2.0" section above) stops at parsing a UMA challenge rather than
acting on one.

**No operation here performs network I/O.** `protected_resource_metadata()`
and `bearer_challenge()` are pure local computation, like `oidc_begin` and
`uma_parse_challenge` — §16's retry policy and §9's single-flight refresh do
not apply, and nothing here touches the SDK client's own session. **Nothing
here is a source of truth about a token either**: the document is a claim a
resource server publishes about itself, and the challenge is a hint given to
a caller that already failed. Whether a request is authorized stays
[§10](#authenticating-a-request-10)'s and [§11](#declarative-helpers-11)'s
decision, unchanged and unreachable from here.

```cpp
#include <axiam/mcp.hpp>

const auto metadata = axiam::protected_resource_metadata({
    "https://mcp.example.com/mcp",           // resource
    {"https://axiam.example.com"},           // authorization_servers
    {"mcp:read", "mcp:tools"},               // scopes_supported
});
// metadata.metadata_path == "/.well-known/oauth-protected-resource/mcp"
// metadata.metadata_url  == "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

Validation happens here and it refuses; it never repairs. A relative
`resource`, one carrying a query or a fragment, `http` on a non-loopback
host, an empty `authorization_servers`, a duplicate scope, or anything else
§28.2 forbids throws `std::invalid_argument` — a configuration mistake an
operator fixes in one line, before any route exists and before any request
is served. `scopes_supported` empty and `resource_documentation` unset both
omit their member from `document.to_json()`'s output — never `null` — and
the caller's scope order is preserved, never sorted.

### Turning the challenge on

`resource_metadata_url` is a new `AuthenticatorOptions` field, next to the
`expected_audience` it makes mandatory:

```cpp
axiam::AuthenticatorOptions options;
options.expected_audience = metadata.document.resource;     // §10.1 row 6 — §28 adds no second option
options.resource_metadata_url = metadata.metadata_url;       // turns §28 on

axiam::TokenAuthenticator auth(client.jwks(), tenant_id, options);
```

Setting `resource_metadata_url` without `expected_audience` is not
discouraged — it is **impossible**: the constructor refuses the pair,
naming both options, before a single request is served (§28.5 rule 2).
Leave `resource_metadata_url` unset (the default) and this authenticator —
and every `AxiamGuard` built from it — behaves byte-for-byte as it did
before §28 existed: no `WWW-Authenticate` on any response, no status
changed. That regression is asserted directly in `tests/test_mcp.cpp`.

`AxiamGuard` gains a second constructor that carries the challenge:

```cpp
axiam::AxiamGuard<MyRequest> guard(
    auth.guard_authenticator<MyRequest>([](const MyRequest& r) {
        return axiam::TokenAuthenticator::bearer_from_authorization(r.header("Authorization"));
    }),
    auth.mcp_challenges(),                 // std::nullopt when §28 is off
    [](const MyRequest& r) { return !r.header("Authorization").empty(); });  // was a credential presented?

try {
    axiam::AxiamUser user = guard(request);
} catch (const axiam::AuthChallengeError& e) {
    response.set_header("WWW-Authenticate", e.challenge());  // vector 1 (no credential) or vector 2 (rejected)
    response.status(401);
}
```

`auth.mcp_challenges()` is this authenticator's own configuration —
`resource_metadata_url` is never re-entered as a second audience option, and
retyping it into a second place is exactly what would let the two drift.
The third argument exists because, by the time `guard_authenticator`'s
`optional<AxiamUser>` comes back, "no credential" and "credential rejected"
have already collapsed into the same `std::nullopt` — RFC 6750 §3 requires
telling them apart (no `error=` parameter vs. `error="invalid_token"`), so
the probe is how the guard recovers that fact. `AuthChallengeError`
**derives from `AuthError`**, so an adapter that has never heard of §28
still catches what it always caught and returns the same 401.

§11's `require_access` gains a matching overload for the one 403 that
carries a challenge:

```cpp
try {
    axiam::require_access(client, user, "mcp:invoke", tool_id, auth.mcp_challenges(), "mcp:tools");
} catch (const axiam::AuthzChallengeError& denial) {
    response.set_header("WWW-Authenticate", denial.challenge());
    response.status(403);
}
```

This throws the challenge-carrying `AuthzChallengeError` **only** when the
route named a scope and the decision's `reason_code` came back `no_grant` —
*ask for more*. A `denied_by_rule` denial, an absent or unrecognised
`reason_code`, or a call with no `scope` argument all throw the same plain
`AuthzError` they always did, with no header: §11's JSON body never changes
either way, and `insufficient_scope` appears **only** inside the challenge
string.

### Serving the document — Crow and Pistache adapters

C++ ships no router, so there is no `serve_protected_resource_metadata`
function (§28.3's carve-out) — the six response rules that function would
enforce elsewhere are enforced by hand, once, in your adapter. Both
walkthroughs below are illustrative: neither framework is a dependency of
this SDK.

**Crow:**

```cpp
crow::SimpleApp app;
const std::string body = metadata.document.to_json();

CROW_ROUTE(app, metadata.metadata_path).methods("GET"_method)(
    [body](const crow::request&) {
        crow::response res(200, body);
        res.set_header("Content-Type", "application/json");
        res.set_header("Cache-Control", "public, max-age=3600");
        res.set_header("Access-Control-Allow-Origin", "*");
        return res;  // no Access-Control-Allow-Credentials — nothing here is per-caller
    });

CROW_ROUTE(app, "/mcp")(
    [&](const crow::request& req) {
        try {
            axiam::AxiamUser user = guard(req);  // your extraction + the guard above
            return crow::response(200, handle(req, user));
        } catch (const axiam::AuthChallengeError& e) {
            crow::response res(401, R"({"error":"authentication_failed"})");
            res.set_header("WWW-Authenticate", e.challenge());
            return res;
        }
    });
```

The metadata route is registered on `app` directly rather than behind
whatever authenticates `/mcp`: §28.3 rule 2 requires it reachable with no
credential of any kind, and a Crow route not wrapped by the guard already
satisfies that — nothing needs exempting explicitly. Where a deployment
*does* run the guard as global Crow middleware, check
`axiam::is_metadata_document_request(auth.mcp_challenges(), req.method_string(), req.url)`
**before** invoking it, and skip straight to the document response above
when it is `true`.

**Pistache:**

```cpp
using namespace Pistache;

Rest::Router router;
const std::string body = metadata.document.to_json();

Rest::Routes::Get(router, metadata.metadata_path,
    [body](const Rest::Request&, Http::ResponseWriter response) {
        response.headers()
            .add<Http::Header::ContentType>(MIME(Application, Json))
            .add<Http::Header::CacheControl>(Http::CacheDirective(Http::CacheDirective::Public))
            .addRaw({"Access-Control-Allow-Origin", "*"});
        response.send(Http::Code::Ok, body);
        return Rest::Route::Result::Ok;
    });

Rest::Routes::Get(router, "/mcp",
    [&](const Rest::Request& req, Http::ResponseWriter response) {
        try {
            axiam::AxiamUser user = guard(req);
            response.send(Http::Code::Ok, handle(req, user));
        } catch (const axiam::AuthChallengeError& e) {
            response.headers().addRaw({"WWW-Authenticate", e.challenge()});
            response.send(Http::Code::Unauthorized, R"({"error":"authentication_failed"})");
        }
        return Rest::Route::Result::Ok;
    });
```

Both snippets serve `document.to_json()` byte-for-byte — §28.3 rule 4
requires the response be identical for every caller, so it is built once,
outside the handler, rather than per request.

### The startup cross-check (§28.5 rule 3)

Where one process builds both the guard and the document — the shape both
walkthroughs above use — `check_mcp_configuration_matches()` catches a
mismatch at startup instead of at whatever client eventually reads a
document that disagrees with the guard's own `aud` check:

```cpp
axiam::check_mcp_configuration_matches(auth.mcp_challenges(), metadata);  // throws std::invalid_argument on a mismatch
```

Where the guard and the document are configured in separate processes,
nothing can be checked — configure both from the one `metadata.metadata_url`
a shared constant provides, and do not call this with guessed values.

### A deliberate scope boundary

The challenge is attached by `AxiamGuard` and by `require_access`'s new
overload — this SDK's two guard entry points. A caller that authenticates
through `TokenAuthenticator::authenticate()` directly and hands the result
to bare `require_auth()`, bypassing `AxiamGuard` entirely, gets the
unmodified `AuthError`/`AuthzError` it always did, with no challenge
attached: those two functions' signatures are untouched, on purpose, so
that the byte-for-byte-when-unconfigured guarantee needs no special case for
them. Route every request through `AxiamGuard` (as the
[§10 section](#authenticating-a-request-10) above already recommends) to get
the challenge on every 401.

Five tests in `tests/test_mcp.cpp` cover §28.9 exactly: the document's shape
and its validation negatives, the challenge's quoting and its refusals, a
401 carrying the challenge, a 403 `insufficient_scope`, and a token whose
`aud` is not this resource — plus the regression proving that, unconfigured,
nothing about `AxiamGuard` or `require_access` changed at all.

## §28.12 RFC 7592 client configuration

A client that registered itself through `POST /oauth2/register` (RFC 7591) received,
once, a `registration_client_uri` and a `registration_access_token`. With the two it
reads, replaces and deletes **its own** registration:

```cpp
// Persisted from the registration response — the token is a bearer credential.
const std::string uri = stored.registration_client_uri;
axiam::Sensitive<std::string> token = stored.registration_access_token;

axiam::ClientRegistration reg = client.read_client_registration(uri, token);
reg.client_name = "Agent v2";                 // change what you mean to change …
axiam::ClientRegistration updated =
    client.update_client_registration(uri, token, reg);   // … the rest round-trips
// PERSIST THIS FIRST: the old token is dead from this moment (§28.12.2 rule 5).
save_registration_token(updated.registration_access_token->expose());
token = *updated.registration_access_token;

client.delete_client_registration(uri, token);            // 204 returns normally
```

- **The URI is used verbatim, and only at this client's origin.** A URI whose scheme,
  host or port differs from the base URL — or an `http` URI unless the base URL is
  `http` on a loopback host — is refused before any request with
  `std::invalid_argument` (C++'s local ValidationError mapping, §28.7), naming no
  part of the URI.
- **It is not the SDK's session.** The bearer goes in `Authorization` and nowhere
  else; the request is `sessionless` — no access token, no cookie read or adopted, no
  CSRF or tenant header, no redirect followed — and a `401` never reaches the §9
  refresh guard.
- **An update is a full replacement.** `ClientRegistration` keeps every member it does
  not name in `extra_json` (the CIBA `backchannel_*` members included), so a read
  passed to an update sends them back; the five server-stated members are dropped and
  `client_id` is set from `metadata.client_id`. A member the read did not carry is
  not sent — `redirect_uris`, `grant_types` and `response_types` are
  `std::optional`, never `[]` for a list the read lacked — and one of an unexpected
  shape is sent back exactly as read (contract 1.59, §34.2 P12.4).
- **Neither write is retried**, on any status or transport error: an update that
  lost its answer has already rotated the token. The read follows §16, never on a 4xx
  other than 408/429.
- A body with an `error` member is an `OAuthProtocolError` at any status (`401
  invalid_token`, `400 invalid_client_metadata`); otherwise §2 by status.
  `registration_access_token` and `client_secret` are `Sensitive`; read the rotated
  token with `expose()`, the one public accessor, to persist it.

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four §27 namespaces, generated from the registry like every other and reached the same
two ways (`client.directory()` or `client.management().directory()`). The `directory`,
`saml` and `ssf` routes take the tenant from the client (`for_tenant()` overrides it);
`scim_targets` is the token's tenant. Writes are never retried; reads (`GET`) are
retried per §16 — transport failure, `408`, `429`, `5xx`, with `Retry-After` honoured
(contract 1.59 R-30) — and never on another `4xx`. A `400` is a
`management::ValidationError` whose `what()` carries the server's `message` (for a
human — never parse it), `404` `NotFoundError`, `409` `ConflictError`. Each operation's
Doxygen repeats the contract's call-site warnings. Secrets on the way in are `Sensitive`
(`bind_secret`, `authorization_header`, `credential`); no response type declares one,
and a decoder meeting one drops it.

**Directory (§30)** — `update` is a sparse `PATCH`; `group_base_dn` / `group_filter` are
tri-state (`std::optional<std::optional<std::string>>`), so "clear" is expressible —
and so are the ten nullable members of `federation().update_config`'s
`UpdateFederationConfigRequest` (§27.15 note 8: `metadata_url`, `idp_signing_cert_pem`,
`idp_metadata_signing_cert_pem`, `provider_slug`, the three OAuth2 endpoints,
`apple_team_id`, `apple_key_id`, `button_icon`):

```cpp
using namespace axiam::management;
UpdateDirectoryConfig patch;
patch.enabled = false;                       // sends exactly {"enabled":false} …
patch.group_filter.emplace(std::nullopt);    // … plus "group_filter":null, which clears it
client.directory().update(patch);

// Moving the connection (url, start_tls, bind_dn, trust anchors) requires the secret
// again — the SDK holds no copy to re-send (§30.3 rule 2).
SetDirectoryConfig set = client.directory().get().to_input();   // bind_secret absent
set.url = "ldaps://dc2.corp.example";
set.bind_secret = axiam::Sensitive<std::string>(secret_from_your_vault);
client.directory().set(set);
```

**SAML (§29)** — parse SP metadata into a **draft** (nothing is stored), review it,
create it. Exactly one of the two sources: the factories make both or neither
unwritable, and a hand-built body with both or neither is `std::invalid_argument`
before any request.

```cpp
auto draft = client.saml().parse_sp_metadata(
    ParseSamlSpMetadata::from_url("https://payroll.example.com/saml/metadata"));
for (const auto& w : draft.warnings) std::cerr << w << '\n';   // human text
SamlServiceProvider sp = client.saml().create_service_provider(draft.service_provider);

auto replacement = client.saml().get_service_provider(sp.id).to_input();  // omitted = default!
replacement.allow_idp_initiated = true;
client.saml().update_service_provider(sp.id, replacement);
```

`SamlIdpInfo::active_credential_id` / `next_credential_id` keep JSON `null` (an empty
slot) apart from an absent member.

**Required members are constructor arguments** (contract 1.59 R-27). The four
replacement inputs — `SamlServiceProviderInput(display_name, entity_id, acs_urls)`,
`SetDirectoryConfig(enabled, kind, url, start_tls, bind_dn, base_dn, user_filter)`,
`ScimTargetInput(name, base_url, auth, scope)` and
`SsfStreamInput(receiver_client_id, audience, delivery_method, events_allowed)` —
have no public default constructor, so none can be built without the members
§29.8, §30.8, §31.8 and §32.8 name; the `to_input()` helpers build them from a read.

**SCIM targets (§31) and SSF streams (§32)** — replacements, so start from the read;
the write-only secret is absent from it and absent keeps the stored one, unless the
write moves the URL:

```cpp
// The four required members are constructor arguments: the input cannot be built
// without them (§31.8 test 3). Optional members are set afterwards.
ScimTargetInput target("Downstream", "https://idp.example.com/scim/v2",
                       ScimTargetAuth::oauth2_client_credentials("https://idp.example.com/token", "axiam"),
                       ScimTargetScope::groups({engineering_group_id}));
target.credential = axiam::Sensitive<std::string>(client_secret_from_your_vault);
auto created = client.scim_targets().create(target);

auto edit = client.scim_targets().get(created.id).to_input();   // credential absent: kept
edit.push_groups = true;
client.scim_targets().update(created.id, edit);

auto stream = client.ssf().get_stream(stream_id).to_input();     // header absent: kept
stream.status = SsfStreamStatus::Paused;
client.ssf().update_stream(stream_id, stream);
```

`SsfStream::to_input()` (contract 1.61, §32.2) sends back what the read carried: its
`updated_at` as `expected_updated_at`, so a write that landed since — the receiver's pause
or narrowing included — makes the update a `409` (`ConflictError`, never retried) instead
of being reverted; and its `events_requested`, where `{}` stays `[]` (the receiver's
"none") rather than being omitted. An `events_requested` you leave unset on an input you
build yourself is *absent*, and absent resets the stream to every event of
`events_allowed`; if you lower `events_allowed`, cut `events_requested` to the new ceiling
before sending.

**The change-taking form (contract 1.62, §32.2).** `SsfStream::to_input(changes)` takes the stream you
read **and the changes to make**, and does the part of a stream edit that is easy to get wrong: it sends
the `events_requested` and the `expected_updated_at` **as read** (the server's own string, byte for byte;
`{}` stays `[]`) and **cuts `events_requested` to the new `events_allowed`** when you lower the ceiling.

```cpp
const auto stream = client.ssf().get_stream(stream_id);
SsfStreamChanges changes;
changes.events_allowed = std::vector<SsfEventType>{ssf_event_type::kSessionRevoked};  // lower the ceiling
client.ssf().update_stream(stream_id, stream.to_input(changes));   // events_requested cut to it
```

An `events_requested` you name in the changes is sent as given (the server judges it); an
`expected_updated_at` assigned `std::optional<std::string>{}` is "none" and the key is omitted. The plain
`to_input()` stays, and **cutting `events_requested` is then your duty** wherever you edit its result. The
three meanings of `events_requested` on an update — absent resets the stream to every allowed event, `{}`
is the receiver's "none", a list is stored as given and refused `400` outside `events_allowed` — are also
on `update_stream`'s documentation, and bind a raw API client the same way.

`ScimTargetAuth` / `ScimTargetScope` are open unions: an unknown `type` decodes, and
sending one is refused locally (`std::invalid_argument`, before any request). Open enums
decode an unknown value as `Unknown`, and a request carrying `Unknown` is refused the same
way (§34.2 P12.2, B5) — replace it before writing a read back. SSF event types are
**strings** (`SsfEventType` is `std::string`, the six URIs named in
`axiam::management::ssf_event_type::k…`, §32.2): an event type this SDK does not list
decodes as itself and is **sent back unchanged** — a read-modify-write of a stream
carrying a URI this SDK has never seen keeps it, and the server judges it (contract 1.60
B4). This SDK keeps no client-side list that refuses a URI you type, because such a list
goes stale; `is_known_ssf_event_type()` only tells you whether a value is one of the six
constants.

## SSF receiver (§32.7)

`axiam::ssf::SsfReceiver` (`#include <axiam/ssf.hpp>`) is for the **relying party**
that receives AXIAM's CAEP / RISC Security Event Tokens:

```cpp
axiam::ssf::SsfReceiverConfig cfg;
cfg.issuer = "https://iam.example.com/t/" + tenant_id;
cfg.audience = "https://rp.example.com/ssf";
cfg.keys = axiam::ssf::SsfKeySource::jwks_uri("https://iam.example.com/oauth2/jwks");
cfg.access_token_provider = [&] {   // poll only: a client-credentials token with ssf.manage
    return client.login_client_credentials("ssf.manage").access_token;
};
axiam::ssf::SsfReceiver receiver(client, cfg);   // replay window: 7 days, the floor

// Push (RFC 8935): first check the Authorization header the stream was given
// (`authorization_header`), in constant time, and answer 401 to anything else: an
// anonymous caller then never reaches the verifier. Then verify, and answer 202 —
// or 400 {"err": e.push_error_code()}.
if (!push_authorization_matches(request_authorization)) return respond(401, "");
try {
    const auto event = receiver.verify_set(request_body);
    if (event.event_type == axiam::ssf::event_types::kSessionRevoked) end_session(event);
} catch (const axiam::ssf::SetVerificationError& e) {
    respond(400, std::string(R"({"err":")") + e.push_error_code() + "\"}");
}

// Poll (RFC 8936): acknowledge what you processed, refuse what you refused.
axiam::ssf::SsfPollOptions next;
for (;;) {
    const auto batch = receiver.poll(stream_id, next);
    next = {};
    next.ack.emplace();
    next.set_errs.emplace();
    for (const auto& e : batch.events) { process(e); next.ack->push_back(e.jti); }
    for (const auto& r : batch.refused) {
        if (r.reason == axiam::ssf::SetFailureReason::kReplayed) {
            next.ack->push_back(r.jti);   // accepted earlier: acknowledge, never report (§34.2 P2)
        } else {
            (*next.set_errs)[r.jti] = axiam::ssf::SetErr::from_reason(r.reason);
        }
    }
    // batch.unjudged: neither acked nor refused — the transmitter offers them again.
}
```

`verify_set` runs the nine steps in §32.7's order and refuses at the first with a
`SetVerificationError` (an `AuthError`) whose `reason_code()` is `malformed`,
`invalid_type`, `invalid_key`, `invalid_issuer`, `invalid_audience`, `invalid_request`
or `replayed`. Only `EdDSA` and `ES384`, only keys from the configured JWKS (or from a discovery
document whose `issuer` matches) — a `jwk` / `x5c` header is never read; an unknown
`kid` triggers one refetch at most once a minute; a JWKS fetch failure is a
`NetworkError`, not a verdict, and — the first fill of an empty cache included — holds
the next fetch off for that same minute, so a JWKS outage is not one fetch per SET
(§34.2 P6). The key cache expires ten minutes after the successful fetch that filled it,
and the next SET fetches again, so a key the transmitter removed stops verifying (contract
1.60, P6). **A verified SET is recorded**, so one re-offered unacked
reads `replayed`: acknowledge what you processed, and acknowledge a `replayed` refusal
too rather than reporting it (contract 1.59, §34.2 P2). `poll` sends only the members you set,
acknowledges nothing itself, is retried per §16 on transport/408/429/5xx only, and
never carries the client's session. **`poll` never keeps a `jti` it does not return**
(§34.2 P1): a SET it could not judge — its key fetch or the replay store failed — is
listed in `unjudged`, in neither `events` nor `refused`, and its `jti` is not recorded,
so the transmitter offers it again; the rest of the batch is still returned. The replay
store is pluggable (`ReplayStore::check_and_record`, atomic) for a receiver running
several instances. A store has three answers — seen, not seen, **cannot answer** — and this
interface gives the third by throwing: `verify_set` raises it as a `NetworkError` with no
reason code (it is never read as `replayed`, which `poll` would hand back as a refusal and
you would acknowledge), and `poll` lists the SET as unjudged, unrecorded and unacknowledged
(§34.2 P4, §32.8 helper test 6). After the first store failure in a batch the store is
asked nothing more: every later SET that passes steps 1 – 8 is unjudged too (contract
1.60, P1). A `poll` that returns leaving SETs unjudged emits §19's `SsfUnjudgedEvent` —
`ssf.poll`, the count and the category (`key_fetch` or `replay_store`), never a `jti` —
because the caller sees no error for it. The default `MemoryReplayStore` is bounded in
time by the replay window and **unbounded in count** (§34.2 P4), and **forgets on restart**.

**A captured SET cannot be replayed later (contract 1.75).** `iat` must lie between
`now - replay_window` and `now + 300 s` (both ends included), otherwise the SET is
`invalid_request`; an accepted `jti` is remembered for `replay_window + 600 s`, which is the
value a `ReplayStore` is given. **The receiver therefore needs a synchronized clock.** A SET
accepted just before a restart can be accepted once more by the in-memory store while it is
still young enough; use a durable store if that matters.

## CIBA (§33)

Client-initiated backchannel authentication, poll and ping modes. The client always
authenticates — `oidc_client_secret()` (client_secret_post), or the §6.1 certificate
(`tls_client_auth`, `client_id` alone) — and a client with neither is refused locally.

```cpp
axiam::CibaInitiateParams req{"openid", axiam::CibaUserHint::login_hint("alice")};
req.binding_message = "W4SCT";            // shown on the approval page
auto initiated = client.ciba_initiate(req);   // NEVER retried; proves nothing about alice

try {
    axiam::OidcTokenSet tokens = client.ciba_await(initiated);   // interval, slow_down, deadline
    store(tokens);                                                // redeemed once: keep them
} catch (const axiam::OAuthProtocolError& e) {
    if (e.is_access_denied()) { /* the user said no */ }
    else if (e.is_expired_token()) { /* nobody answered in time */ }
    else throw;
}
```

**Ping mode** — send a notification token, check the ping, answer `204`, then poll once:

```cpp
const axiam::Sensitive<std::string> notify(random_token());   // keep it for the ping
req.delivery = axiam::CibaDelivery::ping(notify);
auto initiated = client.ciba_initiate(req);

// In your notification endpoint (no I/O; constant-time bearer check):
const auto id = client.ciba_handle_ping(request_headers, request_body, notify);
respond(204);
auto tokens = client.ciba_poll(id);   // pending/slow_down: again at the interval;
                                      // no ping after expires_in/2: fall back to ciba_await
```

**Signed request (§33.2)** — for a client registered with
`backchannel_authentication_request_signing_alg`. Key and algorithm are the caller's;
nothing is defaulted, and a key that cannot sign under the algorithm is refused at
construction (`std::invalid_argument`):

```cpp
req.signer = axiam::CibaRequestSigner::from_pem(
    axiam::CibaSigningAlg::kES256,                 // or kPS256, kEdDSA
    axiam::Sensitive<std::string>(pem_from_your_key_store), "sig-key-1");
client.ciba_initiate(req);   // the form carries only client auth + one signed `request`
```

`ciba_await` takes an injectable `CibaClock` (`CibaAwaitOptions::clock`). On
`ciba_poll` a `5xx` is transient whatever its body — AXIAM's own
`500 {"error":"server_error"}` included — so it is retried per §16 and never ends
`ciba_await` (contract 1.59, §34.2 P8). The
`auth_req_id`, the notification token, the key and the `request` string are never
printed (`Sensitive`, or held only as an OpenSSL key).

## Deferred / follow-ups

- **gRPC transport** (Tonic-parity authz checks), and with it `get_user_info`
  (§1.1), `validate_token` and `introspect_token` (§1.1.1, contract 1.51) —
  the two token operations §10.3 obliges a gRPC-transport SDK to wrap. All
  three are gRPC-only by §1's locked vocabulary and have **no REST
  substitution**: this SDK does not call `POST /oauth2/introspect` in their
  place, since that endpoint authenticates a registered OAuth2 client and is
  outside the SDK method vocabulary. The §6.1 "both transports" rule applies
  once gRPC lands; the REST client already isolates TLS material for reuse.
- **§8 AMQP HMAC consumer** (not required of C++ by the contract).
- **A bundled AMQP client**, and only that. §22.11 keeps the transport deferred:
  there is no maintained AMQP client for these targets this project is willing to
  vendor, which is the same reason §8 has never listed C++ among the SDKs that
  speak AMQP. The **protocol** is no longer deferred with it — see
  [§22 Reactors](#22-reactors-the-protocol-core-over-your-own-transport) — so what
  remains is implementing `axiam::ReactorTransport` over the client you choose.
  Revisit when a vendorable client exists; the wire protocol will not need to
  change for it, and now neither will the runtime.
- **The optional `OidcStateStore`** (§12.3 rule 1). The core §12 operations are
  usable without one and the store is a MAY; a C++ reference implementation with
  the mandated 10-minute TTL, single-use `consume`, and lazy (never
  timer-driven) expiry is a follow-up.
- **Compiling Crow / Pistache example programs.** [§28](#28-mcp-resource-server-helpers-rfc-9728--rfc-6750)
  documents both adapters above; the guard interface is already
  framework-agnostic, but neither framework is vendored here, so there is no
  `examples/*.cpp` that actually links and runs one yet.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
- **The end user's address on a token exchange.** `TokenExchangeParams::client_ip` is sent as
  `axiam_client_ip` when set. It is your statement and the server records it as such, not as
  evidence. Set it only from an address your own service observed; the SDK never takes it from a
  request header.
- **Directory accounts.** The attribute mapped to `user_attribute_map.external_id` binds an account
  to its directory entry, so it must be one users cannot write on their own entry. Keep the
  default, `entryUUID` or `objectGUID`.
- **Trust anchors.** `restart_required` can be `true` beside a `trusted_anchors` number (another
  listener could not be reloaded), so do not derive one from the other; `message` explains.
