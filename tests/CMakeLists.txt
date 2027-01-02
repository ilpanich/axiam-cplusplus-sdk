# A REAL shared library exporting the twelve libaxiam_opaque_ffi symbols, so
# src/opaque.cpp's dlopen/dlsym resolution is exercised against a genuine
# dynamic object rather than jumped over. It performs no cryptography — its
# whole job is to be a library that loads. MODULE rather than SHARED because
# nothing links it; it is only ever dlopen()ed.
add_library(axiam_opaque_stub MODULE opaque_stub.cpp)
set_target_properties(axiam_opaque_stub PROPERTIES PREFIX "lib")

# The same source with one export renamed: a library that loads and is missing
# a symbol, which the loader must refuse rather than half-adopt.
add_library(axiam_opaque_stub_incomplete MODULE opaque_stub.cpp)
target_compile_definitions(axiam_opaque_stub_incomplete PRIVATE AXIAM_OPAQUE_STUB_INCOMPLETE)
set_target_properties(axiam_opaque_stub_incomplete PROPERTIES PREFIX "lib")

# Unit + integration test executable. Uses the vendored self-contained harness
# (third_party/testing/assert.hpp) so it builds fully offline.
add_executable(axiam_cpp_tests
  main.cpp
  management_test_util.cpp
  test_management_generated.cpp
  test_management_models_generated.cpp
  # The branches the generated round-trip suite structurally cannot take: it sends
  # every property the spec declares, so an optional field's ABSENT side, an
  # explicit null, an empty-but-present collection, and free-form JSON text that
  # does not parse are never exercised. Hand-written, not a generator output.
  test_management_models_optional.cpp
  test_management_semantics.cpp
  # Contract 1.54–1.57: the four new namespaces' required tests (§29.8, §30.8,
  # §31.8, §32.8 management).
  test_directory.cpp
  test_saml.cpp
  test_scim_targets.cpp
  test_ssf_management.cpp
  # CONTRACT.md §32.7 (contract 1.56): the SSF receiver helper.
  test_ssf_receiver.cpp
  # CONTRACT.md §27.13 (contract 1.51): the model-level pins C-1's EXECUTED block
  # calls out by name -- SubjectAltName's externally-tagged shape, a subject-side
  # inherit's open-default decode, and CertificateType's open-enum successor value.
  test_contract_151_models.cpp
  # CONTRACT.md §27.15 (contract 1.60): window_minutes passed through unclamped,
  # allow_sha1_signatures read as false when absent, idp_metadata_signing_cert_pem,
  # and note 8's tri-state nullable members on federation.update_config.
  test_contract_160_models.cpp
  # CONTRACT.md §27.11 rule 5 (contract 1.61): Certificate.user_id on both requests and
  # every read -- sent as given, key omitted when unset, null and absent both decode.
  test_contract_161.cpp
  # CONTRACT.md §36 (contract 1.62): the `network` namespace -- §36.8's five required tests
  # (the surface, versions, closed bodies, open decoding and pagination, errors) and the one
  # route that is NOT here, the RADIUS decision (§36.11).
  test_network.cpp
  # CONTRACT.md §27.6.2 / §27.9 (contract 1.62): the `network` namespace in a manifest.
  test_manifest_network.cpp
  # CONTRACT.md §34.6 (contract 1.62) items (e)-(i): the change-taking SSF form (§32.8 test 7),
  # the update_stream call-site text, an assigned null being "none", the server's own
  # expected_updated_at string, and the untyped request user_id.
  test_contract_162.cpp
  # CONTRACT.md §34.15 (contract 1.71): KeyAlgorithm's EcdsaP384 / EcdsaP521 decoded as an open
  # enum and sent as given, and a real P-384 / P-521 mTLS handshake both ways.
  test_contract_171.cpp
  # CONTRACT.md §6.2 (contract 1.70): post-quantum key exchange -- the capability query, and a
  # real handshake against a hybrid-only and an X25519-only local TLS 1.3 server.
  test_contract_170.cpp
  # CONTRACT.md §6.3 (contract 1.73): TLS 1.3 minimum -- a TLS 1.2-only local server is refused,
  # a TLS 1.3 one reached.
  test_contract_173.cpp
  test_contract_174.cpp
  # Contract 1.75.
  test_contract_175.cpp
  test_contract_175_vendor.cpp
  test_contract_176.cpp
  # Contract 1.75 §9 rules 8 and 9 on the bundled transport and its real cookie jar.
  test_session_rules.cpp
  # The session matrix, one test per row.
  test_session_matrix.cpp
  # Management calls beside sign-in and sign-out on a client configured with slugs (TA-44).
  test_scope_id_threads.cpp
  # An id of the session goes out only under that session (§27.4 rule 3, R-29).
  test_scope_id_session.cpp
  test_session_recheck.cpp
  test_curl_callbacks.cpp
  # CONTRACT.md §5.2 rule 1 (contract 1.51): the acting-tenant helper -- sent when
  # set, absent when not, gated on a held login result, and part of the §17 memo key.
  test_acting_tenant.cpp
  # CONTRACT.md §6.1 rules 6-10 (contract 1.51): authenticate_device()'s reachability
  # gate, token adoption, stale-cookie withholding, and no-refresh-on-401.
  test_device_auth.cpp
  # CONTRACT.md §6.1 rule 6 (contract 1.51): the SAME call, at the wire, over a REAL
  # loopback TLS connection -- what the fake transport above cannot see libcurl add on
  # its own (a defect this SDK had independently of client.cpp's own explicit header).
  test_device_auth_tls.cpp
  # CONTRACT.md §5.2 rule 1 (contract 1.51): the acting-tenant gate reset on every
  # SSO/federation session completion, with each completion's refused-completion twin.
  test_sso_gate_reset.cpp
  # CONTRACT.md §27.6.1 (contract 1.51): the three manifest additions -- resource
  # metadata, the two-shape role binding, and service_accounts.
  test_manifest_additions.cpp
  # Dogfooding plan §13 row-17: the two flat-entity-tier manifest defects this port
  # fixes -- parent_id never sent for a nested resource, and a silent resource_type
  # default to "folder".
  test_manifest_nested_resources.cpp
  # The contract 1.34 §5.2.2 / 1.35 §5.2.3 rules. Uses the management rig AND the
  # OPAQUE fake: the acting-tenant/principal-tenant distinction shows up on both
  # surfaces, and splitting it in two would hide that they are one rule.
  test_contract_135.cpp
  test_management_manifest.cpp
  test_sensitive.cpp
  test_version_policy.cpp
  test_errors.cpp
  test_rule9_binding.cpp
  test_builder.cpp
  test_client.cpp
  # The other side of every guard in src/client.cpp: a server answer with a field
  # absent, of the wrong JSON type, or not parseable at all, plus the base_url and
  # builder arguments a caller gets wrong.
  test_client_robustness.cpp
  test_single_flight.cpp
  test_refresh_guard.cpp
  test_guard.cpp
  # CONTRACT.md §28 (contract 1.48): the RFC 9728 protected-resource metadata
  # document, the RFC 6750 bearer challenge, and the AxiamGuard/require_access
  # opt-in that attaches it to a 401/403 — plus the regression proving that,
  # unconfigured, both are byte-for-byte what they were before §28 existed.
  test_mcp.cpp
  test_reason_code.cpp
  test_d5_conformance.cpp
  test_jwks.cpp
  # The rejection half of §12 signature verification and §21 certificate binding:
  # malformed key sets, non-Ed25519 JWKs, wrong-shaped compact tokens, and every
  # `cnf` shape that decides whether a sender-constrained token stays constrained.
  test_jwks_robustness.cpp
  # §12.4 rule 2 stale-if-error bound (contract 1.69, D-10) on an injected clock.
  test_jwks_stale.cpp
  test_authenticator.cpp
  test_webhook.cpp
  # CONTRACT.md §13 (contract 1.75): the shared v2 signature vectors.
  test_webhook_v2.cpp
  test_uma.cpp
  test_uma_challenge.cpp
  test_oidc.cpp
  test_mtls_endpoint_aliases.cpp
  test_revocation.cpp
  test_oidc_grants.cpp
  # CONTRACT.md §37 (contract 1.65): native sign-in with a provider ID token, plus the
  # `idp_hint` of §12.1 / §26.2 rule 8 and the §9 refresh-reuse confirmation.
  test_native_signin.cpp
  test_oidc_errors.cpp
  # CONTRACT.md §28.12 (contract 1.53): RFC 7592 client configuration.
  test_client_registration.cpp
  # CONTRACT.md §33 (contract 1.58): CIBA, including the §33.2 signed form.
  test_ciba.cpp
  test_oidc_login_providers.cpp
  # §23 OPAQUE: the binding — exchange lifetime, key-stretching selection,
  # error taxonomy — driven against a fake Native that counts every handle the
  # SDK is given, plus the REAL dlopen loader against a stub shared library.
  test_opaque_binding.cpp
  # §23 OPAQUE: the two HTTP calls around it — what goes on the wire, what does
  # NOT, and which failures may fall back to login().
  test_opaque_login.cpp
  # Contract 1.28: §24 WebAuthn, §25 account lifecycle, §26 PAR. All three are
  # wire-shape suites — what §24.0 is about is that the server's options and the
  # authenticator's response cross this SDK unchanged, and the only way to
  # assert that is to look at the bytes that went out.
  test_webauthn.cpp
  test_account.cpp
  test_oidc_par.cpp
  # CONTRACT.md §22 (contract 1.28): the reactor protocol core over a
  # caller-supplied transport, run against the COMMITTED §22.13 reference vectors
  # — generated by the server's own sign path, so a byte out of place in the
  # canonical form is caught against a number the server computed rather than
  # against this implementation's own opinion. Plus §8b rules 1–5, which §22.11
  # rule 3 requires as a public tested function rather than a paragraph.
  test_reactor.cpp
  # CONTRACT.md §34.21 (contract 1.77): the shared conformance vectors.
  test_conformance_vectors.cpp
  test_contract_177.cpp
  test_integration_curl.cpp
  test_transport_concurrency.cpp
  test_transport_reuse.cpp
  # CONTRACT.md §34.2 P11 / §34.4 A6 (contract 1.60): a never-retried write goes on a fresh
  # connection and arrives exactly once at a server that reads it and drops it.
  test_transport_fresh_write.cpp
)

# test_version_policy.cpp reads CMakeLists.txt and the CI workflow, so it needs the
# repository root as an absolute path rather than a guess at ctest's working
# directory.
target_compile_definitions(axiam_cpp_tests
  PRIVATE AXIAM_REPO_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/..")

target_compile_definitions(axiam_cpp_tests PRIVATE
  AXIAM_REACTOR_VECTORS="${CMAKE_SOURCE_DIR}/examples/reactor/reactor_v2_reference_vectors.json")

target_compile_definitions(axiam_cpp_tests PRIVATE
  AXIAM_CONFORMANCE_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/testdata/conformance-vectors.json")

target_compile_definitions(axiam_cpp_tests PRIVATE
  AXIAM_WEBHOOK_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/testdata/webhook-signature-vectors.json")

target_include_directories(axiam_cpp_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  # src/ is on the path so the internal (non-installed) §9 refresh guard header
  # can be unit-tested directly; see tests/test_refresh_guard.cpp.
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/testing
  ${CMAKE_SOURCE_DIR}/third_party/nlohmann
  # third_party/ itself, so the vendored header resolves as <nlohmann/json.hpp> --
  # the spelling src/management_json.hpp uses, which tests/test_management_models_generated.cpp
  # includes to reach the generated JSON hooks directly.
  ${CMAKE_SOURCE_DIR}/third_party
)

target_link_libraries(axiam_cpp_tests PRIVATE
  axiam_cpp
  OpenSSL::SSL
  OpenSSL::Crypto
)

find_package(Threads REQUIRED)
target_link_libraries(axiam_cpp_tests PRIVATE Threads::Threads)

if(AXIAM_ENABLE_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(axiam_cpp_tests PRIVATE --coverage -O0 -g)
  target_link_options(axiam_cpp_tests PRIVATE --coverage)
endif()

# The stub paths reach the suite as compile definitions rather than argv, so it
# stays runnable by `ctest` with no arguments.
add_dependencies(axiam_cpp_tests axiam_opaque_stub axiam_opaque_stub_incomplete)
target_compile_definitions(axiam_cpp_tests PRIVATE
  AXIAM_OPAQUE_STUB_PATH="$<TARGET_FILE:axiam_opaque_stub>"
  AXIAM_OPAQUE_STUB_INCOMPLETE_PATH="$<TARGET_FILE:axiam_opaque_stub_incomplete>")

add_test(NAME axiam_cpp_tests COMMAND axiam_cpp_tests)
set_tests_properties(axiam_cpp_tests PROPERTIES TIMEOUT 120)

# glibc reports the main executable's dladdr name as argv[0], as given. Start the binary by a
# RELATIVE path (the coverage workflow does) and require the SDK directory to still resolve.
if(UNIX AND NOT APPLE)
  add_test(NAME opaque_sdk_dir_relative_launch
    COMMAND sh -c "cd \"$1\" && AXIAM_TEST_FILTER='the SDK directory is absolute' ./\"$2\""
            sh "$<TARGET_FILE_DIR:axiam_cpp_tests>/.." "tests/$<TARGET_FILE_NAME:axiam_cpp_tests>")
  set_tests_properties(opaque_sdk_dir_relative_launch PROPERTIES TIMEOUT 60)
endif()

# H-095: OPAQUE leaves no copy of KE3 or of the registration record in released memory. Its
# own binary, since it replaces the global operator delete (and needs glibc to size a block).
if(UNIX AND NOT APPLE)
  add_executable(axiam_opaque_wipe_test test_opaque_wipe.cpp)
  target_link_libraries(axiam_opaque_wipe_test PRIVATE axiam_cpp OpenSSL::Crypto)
  add_test(NAME opaque_wipe COMMAND axiam_opaque_wipe_test)
  set_tests_properties(opaque_wipe PROPERTIES TIMEOUT 60)
endif()

# C162-02, C165-03: the ABI version. A public type the caller holds grew in 1.1.0, in 1.1.1, in 1.1.2, with
# contract 1.65 (the generated management structs) and in 1.4.0 (`AuditLogEntry`, `JwtVerification`), and contract 1.71
# renumbered `KeyAlgorithm::Unknown`, and contract 1.75 (`AuthenticatorOptions`, `AxiamUser`, `PlannedChange`) and contracts 1.76 and 1.77 (generated models and grown public types), so the shared library is libaxiam_cpp.so.10 while the package stays 1.x (CMakeLists.txt, AXIAM_SOVERSION). Only a
# shared ELF build has a SONAME to read.
if(BUILD_SHARED_LIBS AND UNIX AND NOT APPLE)
  find_program(AXIAM_READELF readelf)
  if(AXIAM_READELF)
    add_test(NAME abi_soname
      COMMAND ${CMAKE_COMMAND}
        -DREADELF=${AXIAM_READELF}
        -DLIB=$<TARGET_FILE:axiam_cpp>
        -DEXPECTED=libaxiam_cpp.so.${AXIAM_SOVERSION}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/check_soname.cmake)
  else()
    message(WARNING "readelf not found: the abi_soname test is not registered")
  endif()
endif()
