# Examples

Small, self-contained programs that link the public `axiam::axiam_cpp` target
exactly as a downstream consumer would. They **compile without a live AXIAM
server** and read all connection details from environment variables, so you can
build them offline and run them against a real server when you have one.

| Example | Shows |
|---------|-------|
| [`login_mfa.cpp`](login_mfa.cpp)   | Two-phase login + MFA verify (CONTRACT.md §1, §5, §5.1) |
| [`opaque_login.cpp`](opaque_login.cpp) | The §23 OPAQUE (RFC 9807) exchange: which failures may fall back to `login()` and which must not, and the registration record the server cannot build for itself |
| [`rest_authz.cpp`](rest_authz.cpp) | `check_access` / `can` / `batch_check` (CONTRACT.md §1) |
| [`telemetry_hook.cpp`](telemetry_hook.cpp) | Metrics without a metrics dependency: §19 hooks, the §16 retry signal, the §19.2 rule 6 clamp warning, and §18 `close()` |
| [`uma_resource_server.cpp`](uma_resource_server.cpp) | UMA 2.0 (§20), emit half: sign in as a service account, authenticate the caller with an audience and `accept_permission_tokens` (§10.1 rule 14), and answer a denial with `WWW-Authenticate: UMA` |
| [`uma_client.cpp`](uma_client.cpp) | The other half: parse the challenge, make the **trust decision** §20.3 keeps in the caller's hands, then exchange the ticket for an RPT |
| [`management_basics.cpp`](management_basics.cpp) | The §27 management API: paging, searching, per-call scope, a sparse update and the error map. Writes only with `AXIAM_WRITE=1` |
| [`management_manifest.cpp`](management_manifest.cpp) | A declarative manifest (§27.6/§27.7): one group holding one role on two resources, `plan` (with its `remove` lines) before `apply`. Writes only with `AXIAM_APPLY=1` |
| [`device_mtls_provisioning.cpp`](device_mtls_provisioning.cpp) | Provision a device certificate (`AXIAM_PROVISION=1`), then authenticate as the device over mTLS (§6.1) |
| [`webauthn_passkeys.cpp`](webauthn_passkeys.cpp) | Passkeys (§24): the six wire operations and §24.6a's JSON bridge — and why there is no ceremony helper here, since a C++ program has no authenticator and §24.6b rule 2 forbids emulating one |
| [`account_lifecycle.cpp`](account_lifecycle.cpp) | The calls a user makes about their own account (§25): voluntary and forced TOTP enrolment, email verification, and a password reset that discloses nothing about whether the address exists |
| [`par_login.cpp`](par_login.cpp) | Pushed authorization requests (§26, RFC 9126): the push answers **201**, and the redirect carries exactly `client_id` and `request_uri` |
| [`reactor/`](reactor/README.md) | A §22 reactor on the SDK's protocol core (§22.11): the §8b broker-URL guard, the §22.14 binder, and the runtime driven over a transport skeleton you replace with your own AMQP client — checked against the committed §22.13 vectors |

## Build

Examples are gated behind the `AXIAM_BUILD_EXAMPLES` CMake option (OFF by
default), mirroring `AXIAM_BUILD_TESTS`:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DAXIAM_BUILD_EXAMPLES=ON
cmake --build build -j
```

The binaries land in `build/examples/`.

## Run

Configuration is read from the environment (defaults in parentheses).

| Variable | Default | Meaning |
|----------|---------|---------|
| `AXIAM_BASE_URL`    | `https://localhost:8443` | Server base URL |
| `AXIAM_TENANT_SLUG` | `acme` | Tenant slug (§5 — mandatory) |
| `AXIAM_ORG_SLUG`    | `acme` | Organization slug (§5.1 — mandatory for every password sign-in and refresh) |
| `AXIAM_EMAIL`       | `user@example.com` | Login username / email |
| `AXIAM_PASSWORD`    | `changeme` | Login password |
| `AXIAM_TOTP_CODE`   | `000000` | TOTP code (login_mfa, opaque_login) |
| `AXIAM_USERNAME`    | `alice` / `admin` | Account name (opaque_login / the management examples, whose `AXIAM_PASSWORD` defaults to `admin`) |
| `AXIAM_NEW_PASSWORD` | unset | Set it to make `opaque_login` also build a registration record |
| `AXIAM_OPAQUE_LIBRARY` | unset | Full path to `libaxiam_opaque_ffi` when it is not already on the loader path (opaque_login) |
| `AXIAM_TENANT_ID`   | a placeholder UUID | Tenant UUID — a **body** field for §25, a query parameter for §26, and what the UMA pair and token_exchange need |
| `AXIAM_CLIENT_CERT_FILE` / `AXIAM_CLIENT_KEY_FILE` | unset | The service account's device certificate (uma_resource_server). Its role needs `authz:check_as` |
| `AXIAM_CA_FILE` | unset | Extra CA for a private server certificate (UMA pair) |
| `AXIAM_PAT` | a placeholder | Protection API token (uma_resource_server) |
| `AXIAM_CALLER_TOKEN` | unset | The inbound caller's access token or RPT (uma_resource_server) |
| `AXIAM_USER_TOKEN` / `AXIAM_WWW_AUTHENTICATE` | a placeholder / unset | The requesting party's access token and the challenge to redeem (uma_client) |
| `AXIAM_RESET_TOKEN` | unset | Set it to carry `account_lifecycle` past the reset request into `reset/context` |
| `AXIAM_OIDC_CLIENT_ID` / `AXIAM_OIDC_CLIENT_SECRET` | `example-rp` / `example-secret` | Relying-party identity (oidc_login, device_login, par_login) |
| `AXIAM_REDIRECT_URI` | `https://app.example.com/callback` | Replayed byte-identically at exchange time (par_login) |
| `AXIAM_AUTH_CODE`   | unset | Set it to make `par_login` also run the exchange |
| `AXIAM_APPLY` | unset | Set to `1` to let `management_manifest` apply its plan; read the `remove` lines first |
| `AXIAM_RESOURCE_ID` | all-zero UUID | Resource id to check (rest_authz only) |
| `AXIAM_PREFER_STRONGEST_KEX` | unset | Set it to list `SecP384r1MLKEM1024` first (rest_authz) |

```bash
export AXIAM_BASE_URL=https://your-axiam-host:8443
export AXIAM_ORG_SLUG=acme
export AXIAM_TENANT_SLUG=acme
export AXIAM_EMAIL=alice@acme.example
export AXIAM_PASSWORD='correct horse battery staple'

./build/examples/axiam_example_login_mfa
./build/examples/axiam_example_rest_authz
./build/examples/axiam_example_telemetry_hook
./build/examples/axiam_example_uma_resource_server
AXIAM_WWW_AUTHENTICATE='UMA realm="invoices", as_uri="…", ticket="…"' \
  ./build/examples/axiam_example_uma_client
```

> **Why org context?** A tenant slug is only unique within an organization, so
> §5.1 requires an org identifier for login and refresh. Without it the server
> rejects login with HTTP 400 `must provide org_id or org_slug`. Both examples
> build the client with `.tenant_slug(...)` **and** `.org_slug(...)`.
