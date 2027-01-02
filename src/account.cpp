// axiam account lifecycle and MFA enrolment — CONTRACT.md §25.
//
// Nine operations, six of them deliberately unauthenticated. A user who cannot
// log in is the entire audience for a password reset, and a user whose email is
// unverified may have no session at all — an SDK that required one would make
// both unreachable.
#include "numeric_date.hpp"
#include "axiam/account.hpp"
#include "json_safe.hpp"

#include <cstdio>
#include <mutex>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "axiam/client.hpp"
#include "axiam/errors.hpp"
#include "client_impl.hpp"
#include "uri_text.hpp"

namespace axiam {
namespace {

using json = nlohmann::json;

constexpr const char* kMfaEnroll = "/api/v1/auth/mfa/enroll";
constexpr const char* kMfaConfirm = "/api/v1/auth/mfa/confirm";
constexpr const char* kMfaSetupEnroll = "/api/v1/auth/mfa/setup/enroll";
constexpr const char* kMfaSetupConfirm = "/api/v1/auth/mfa/setup/confirm";
constexpr const char* kVerifyEmail = "/api/v1/auth/verify-email";
constexpr const char* kResendVerification = "/api/v1/auth/resend-verification";
constexpr const char* kResendOwnVerification = "/api/v1/users/me/resend-verification";
constexpr const char* kReset = "/api/v1/auth/reset";
constexpr const char* kResetContext = "/api/v1/auth/reset/context";
constexpr const char* kResetConfirm = "/api/v1/auth/reset/confirm";

/// RFC 3986 percent-encoding for a query-parameter value.
///
/// A token spliced into a query raw can end the query early or land in the path,
/// and the 404 that produces reads EXACTLY like an expired token — the worst
/// possible failure mode for someone trying to debug a reset link.
using detail::percent_encode;

/// POST a JSON body, accepting the whole 2xx range.
///
/// Three of the nine answer `204 No Content`. An SDK that insists on a JSON body
/// reports every successful reset as a failure.
HttpResponse post(Client::Impl& impl, const char* path, const std::string& body) {
    const HttpResponse resp = impl.send_current("POST", path, body);
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);
    return resp;
}

/// Read an `MfaEnrollResponse`, wrapping BOTH halves (§25.3).
MfaEnrollment read_enrollment(const HttpResponse& resp) {
    const json j = json::parse(resp.body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        // A 200 whose body cannot be parsed is not an enrolment with missing
        // fields: there is no secret to show, and an empty wrapper would send
        // the user to scan a QR code for a factor that can never confirm.
        throw NetworkError("mfa enrolment: response body is not a JSON object",
                           "malformed_body");
    }
    MfaEnrollment enrollment;
    enrollment.secret_base32 = Sensitive<std::string>(detail::str_or(j, "secret_base32"));
    // §25.3: the URI CONTAINS the secret, so it is wrapped too. Wrapping the
    // bare secret and leaving this one a plain string wraps nothing — the URI is
    // the field that actually gets logged, because it is the one the caller
    // passes to a QR renderer.
    enrollment.totp_uri = Sensitive<std::string>(detail::str_or(j, "totp_uri"));
    return enrollment;
}

}  // namespace

namespace detail {

void adopt_completed_session(Client::Impl& impl, const Client::Impl::SignIn& sign_in,
                             const HttpResponse& resp, LoginResult& result) {
    const json j = json::parse(resp.body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        // §9 rule 10: an answer that cannot be read yields no session.
        throw NetworkError("sign-in: the response body is not a JSON object", "malformed_body");
    }
    result.session_id = detail::str_or(j, "session_id");
    result.expires_in = detail::wire_int_or(j, "expires_in", 0);
    // §5.2 / §5.2.2 / §5.2.3: one reader for every completion, so the
    // principal it establishes carries the same flag and the same scope, and
    // §5.2.2's "absent means EQUAL" fallback lives in parse_user() alone.
    if (j.contains("user") && j["user"].is_object()) result.user = parse_user(j["user"]);

    std::optional<std::string> tenant;
    if (result.user && !result.user->tenant_id.empty()) tenant = result.user->tenant_id;
    if (!tenant) tenant = access_claim(resp, "tenant_id");
    // D-14: the body carries no usable `org_id` for every sign-in kind; the access token does.
    std::optional<std::string> org = access_claim(resp, "org_id");
    if (!org && result.user) org = result.user->org_id;

    impl.adopt(sign_in, [&] {
        impl.session = true;
        // C-12 N4.4: this completes a session, so any device credential this client
        // had previously adopted (authenticate_device()) is replaced.
        impl.release_device_credential_locked();
        // §5.2 rule 1 gate: reset to exactly what THIS response reported -- never
        // carried over from an earlier login.
        impl.record_identity_locked(result.user, tenant, org);
    });
}

LoginResult adopt_setup_completion(Client::Impl& impl, const Client::Impl::SignIn& sign_in,
                                   const HttpResponse& resp) {
    LoginResult result;
    adopt_completed_session(impl, sign_in, resp, result);
    return result;
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Voluntary enrolment
// ---------------------------------------------------------------------------

MfaEnrollment Client::mfa_enroll() {
    p_->ensure_open();
    p_->ensure_not_logged_out();
    // §25.2 rule 3: the memo is NOT cleared. The subject has not changed, and
    // discarding a warm memo on an unrelated profile action is a needless round
    // trip for every check that follows.
    return read_enrollment(p_->execute("POST", kMfaEnroll, "{}", /*allow_refresh=*/true));
}

bool Client::mfa_confirm(const std::string& totp_code,
                         const std::optional<Sensitive<std::string>>& current_password,
                         const std::optional<Sensitive<std::string>>& step_up_token,
                         const std::optional<SecondFactorProof>& factor_proof) {
    p_->ensure_open();
    p_->ensure_not_logged_out();
    json body = json::object();
    body["totp_code"] = totp_code;
    // §5.2 rule 4: present only when the caller gave one.
    if (current_password) body["current_password"] = current_password->expose();
    if (step_up_token) body["step_up_token"] = step_up_token->expose();
    if (factor_proof) body["factor_proof"] = json::parse(detail::reveal(factor_proof->wire_json()));
    const HttpResponse resp = post(*p_, kMfaConfirm, detail::to_body(body));
    const json j = json::parse(resp.body, nullptr, false);
    // The SERVER's answer, not the status code: a 200 that says
    // `mfa_enabled: false` is a successful call reporting a factor that did not
    // turn on, and collapsing the two loses that.
    return !j.is_discarded() && detail::bool_or(j, "mfa_enabled");
}

// ---------------------------------------------------------------------------
// Forced enrolment (§25.2 rule 2)
// ---------------------------------------------------------------------------

MfaEnrollment Client::mfa_setup_enroll(const Sensitive<std::string>& setup_token) {
    p_->ensure_open();
    // No session yet — the login that produced this token stopped short of one.
    // An SDK that required a session here would make the forced path
    // unreachable.
    json body = json::object();
    body["setup_token"] = detail::reveal(setup_token);
    return read_enrollment(post(*p_, kMfaSetupEnroll, detail::to_body(body)));
}

LoginResult Client::mfa_setup_confirm(const Sensitive<std::string>& setup_token,
                                      const std::string& totp_code) {
    p_->ensure_open();
    const Impl::SignIn sign_in = p_->begin_sign_in();
    // §25.2 rule 2: this IS the completion of a login, so §24.3's adoption rules
    // apply verbatim — including clearing the §17 memo, on the caller's intent,
    // before the wire.
    if (p_->memo) p_->memo->clear();

    json body = json::object();
    body["setup_token"] = detail::reveal(setup_token);
    body["totp_code"] = totp_code;
    const HttpResponse resp = p_->send_in(sign_in.session, "POST", kMfaSetupConfirm, detail::to_body(body));
    p_->ensure_still_wanted(sign_in);
    if (resp.status < 200 || resp.status >= 300) Client::Impl::raise_for_status(resp);

    return detail::adopt_setup_completion(*p_, sign_in, resp);
}

// ---------------------------------------------------------------------------
// Email verification (§25.1)
// ---------------------------------------------------------------------------

void Client::verify_email(const Sensitive<std::string>& token, const std::string& tenant_id) {
    p_->ensure_open();
    json body = json::object();
    body["token"] = detail::reveal(token);
    // A BODY field: this is not an /oauth2 endpoint, so §12.1 rule 2's
    // query-parameter convention does not reach it, and putting it in the query
    // earns a 400 that reads like a bad token.
    body["tenant_id"] = tenant_id;
    post(*p_, kVerifyEmail, detail::to_body(body));
}

void Client::resend_verification(const std::string& email, const std::string& tenant_id) {
    p_->ensure_open();
    json body = json::object();
    body["email"] = email;
    body["tenant_id"] = tenant_id;
    post(*p_, kResendVerification, detail::to_body(body));
}

void Client::resend_own_verification() {
    p_->ensure_open();
    p_->ensure_not_logged_out();
    // §25.7: session-authenticated, and the refusal is raised HERE, with no wire call.
    // Sending it anyway would leave a rejected request in the audit log for what is a
    // programming error on this side.
    {
        std::lock_guard<std::mutex> lock(p_->state_mtx);
        if (!p_->session) {
            throw AuthError(
                "resend_own_verification requires an authenticated session: it resends the "
                "mail for the account you are signed in to, and names no address "
                "(CONTRACT.md §25.7). Use resend_verification(email, tenant_id) when there "
                "is no session.");
        }
    }
    // The empty object, exactly as mfa_enroll() sends: the server takes the address off
    // the caller's own record, and §25.6 asks for a request carrying NO address field.
    p_->execute("POST", kResendOwnVerification, "{}", /*allow_refresh=*/true);
}

// ---------------------------------------------------------------------------
// Password reset (§25.4)
// ---------------------------------------------------------------------------

void Client::request_password_reset(const PasswordResetRequest& request) {
    p_->ensure_open();
    if (request.email.empty()) throw AuthError("request_password_reset needs an email address");

    json body = json::object();
    body["email"] = request.email;
    // Only ONE form per level, and an override beats the configured value: a
    // server handed both has to decide which one it trusts.
    if (request.org_slug) {
        body["org_slug"] = *request.org_slug;
    } else if (p_->org_slug) {
        body["org_slug"] = *p_->org_slug;
    } else if (p_->org_id) {
        body["org_id"] = *p_->org_id;
    }
    if (request.tenant_id) {
        body["tenant_id"] = *request.tenant_id;
    } else if (request.tenant_slug) {
        body["tenant_slug"] = *request.tenant_slug;
    } else if (p_->tenant_id) {
        body["tenant_id"] = *p_->tenant_id;
    } else if (p_->tenant_slug) {
        body["tenant_slug"] = *p_->tenant_slug;
    }
    // §25.4: the server answers identically whether or not the address exists,
    // and nothing here tells the two apart.
    post(*p_, kReset, detail::to_body(body));
}

PasswordResetContext Client::password_reset_context(const Sensitive<std::string>& token) {
    p_->ensure_open();
    const std::string path = std::string(kResetContext) + "?token=" + percent_encode(detail::reveal(token));
    HttpResponse resp;
    try {
        resp = p_->send_current("GET", path, "");
    } catch (const NetworkError& e) {
        // §12.1 rule 3: the URL holds the reset token, and a transport may quote either.
        const std::string what = e.what();
        if (what.find("?token=") == std::string::npos &&
            what.find(detail::reveal(token)) == std::string::npos) {
            throw;
        }
        throw NetworkError("reset context: transport failure (its message named the request URL)");
    }
    if (resp.status < 200 || resp.status >= 300) {
        // §25.4 rule 3: a 404 means unknown, expired OR already-consumed,
        // deliberately without distinguishing them; this SDK does not
        // distinguish them either, and the message must not invent a
        // distinction the server refused to make.
        Client::Impl::raise_for_status(resp);
    }

    const json j = json::parse(resp.body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        // A 200 whose body did not parse is NOT "this tenant has no OPAQUE".
        // Reporting it as one hands the caller permission to send a plaintext
        // password to a tenant that may be in `opaque_mode: required`.
        throw NetworkError("reset context: response body is not a JSON object",
                           "malformed_body");
    }

    PasswordResetContext context;
    if (j.contains("opaque") && j["opaque"].is_object()) {
        // Forwarded to the §23 helpers as TEXT. This SDK does not model,
        // validate or re-encode the block — it cannot, and anything it did to it
        // would be a guess about a protocol it deliberately does not implement.
        context.opaque_json = j["opaque"].dump();
    }
    return context;
}

void Client::confirm_password_reset(const PasswordResetConfirmation& confirmation) {
    p_->ensure_open();
    if (confirmation.tenant_id.empty()) {
        throw AuthError("confirm_password_reset needs a tenant_id (a BODY field, CONTRACT.md §25.1)");
    }

    json body = json::object();
    body["token"] = detail::reveal(confirmation.token);
    body["new_password"] = detail::reveal(confirmation.new_password);
    body["tenant_id"] = confirmation.tenant_id;
    if (confirmation.opaque_json && !confirmation.opaque_json->empty()) {
        const json opaque = json::parse(*confirmation.opaque_json, nullptr, false);
        if (opaque.is_discarded()) {
            throw AuthError("confirm_password_reset: opaque_json is not valid JSON");
        }
        body["opaque"] = opaque;
    }
    post(*p_, kResetConfirm, detail::to_body(body));
}

}  // namespace axiam
