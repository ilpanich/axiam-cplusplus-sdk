// §2 Error taxonomy — exactly three top-level error types, exposed as an
// exception hierarchy rooted at AxiamError.
#pragma once

#include <optional>
#include <stdexcept>
#include <string>

namespace axiam {

/// Base class for every error the SDK raises. Never carries raw token material.
class AxiamError : public std::runtime_error {
public:
    explicit AxiamError(const std::string& message) : std::runtime_error(message) {}
};

/// Authentication failure: wrong credentials, expired session, MFA failure,
/// or a 401 on the refresh call itself. Maps HTTP 401.
class AuthError : public AxiamError {
public:
    explicit AuthError(const std::string& message) : AxiamError(message) {}
};

/// Authorization failure: authenticated but not permitted. Maps HTTP 403 / 409.
/// Carries the denied action / resource id when the server provides them.
class AuthzError : public AxiamError {
public:
    explicit AuthzError(const std::string& message) : AxiamError(message) {}

    AuthzError(const std::string& message, std::optional<std::string> action,
               std::optional<std::string> resource_id,
               std::optional<std::string> reason_code = std::nullopt)
        : AxiamError(message),
          action_(std::move(action)),
          resource_id_(std::move(resource_id)),
          reason_code_(std::move(reason_code)) {}

    const std::optional<std::string>& action() const noexcept { return action_; }
    const std::optional<std::string>& resource_id() const noexcept { return resource_id_; }
    /// The refusal body's `reason_code`, as it came.
    const std::optional<std::string>& reason_code() const noexcept { return reason_code_; }

private:
    std::optional<std::string> action_;
    std::optional<std::string> resource_id_;
    std::optional<std::string> reason_code_;
};

/// CONTRACT.md §2 (contract 1.77): a change on the caller's own account needs a proof of a second
/// factor it already has (`403`, `error` `step_up_required`, `reason_code` `second_factor`). The
/// sign-in stands and nothing was spent: ask the person, then repeat the call with the first proof
/// **and** a SecondFactorProof.
class SecondFactorRequired : public AuthzError {
public:
    using AuthzError::AuthzError;
};

/// An authorization failure that additionally names where to obtain authority
/// (CONTRACT.md §20.3): the resource server minted a permission ticket for the
/// pair the caller lacked, and this carries the formatted
/// `WWW-Authenticate: UMA` value naming it.
///
/// Derives from AuthzError on purpose. An adapter that knows nothing about UMA
/// catches AuthzError and returns the same 403 it always did; one that does
/// catches this first (or dynamic_casts) and copies challenge() onto the
/// response. The addition can never turn a denial into a different outcome.
///
/// **The challenge is not in what()**, and that is deliberate: the value carries
/// a live permission ticket for its 60 seconds (§20.6), and what() is what ends
/// up in a log line.
class AuthzChallengeError : public AuthzError {
public:
    AuthzChallengeError(const std::string& message, std::string challenge,
                        std::optional<std::string> action = std::nullopt,
                        std::optional<std::string> resource_id = std::nullopt)
        : AuthzError(message, std::move(action), std::move(resource_id)),
          challenge_(std::move(challenge)) {}

    /// The formatted `WWW-Authenticate` value. Send it as a header; do not log it.
    const std::string& challenge() const noexcept { return challenge_; }

private:
    std::string challenge_;
};

/// An authentication failure that additionally carries a formatted
/// `WWW-Authenticate: Bearer ...` challenge (CONTRACT.md §28.4 / §28.5 rule 4).
///
/// Derives from AuthError on purpose, mirroring AuthzChallengeError below it:
/// an adapter that knows nothing about §28 still catches AuthError and returns
/// the same 401 it always did; one that does catches this first (or
/// dynamic_casts) and copies challenge() onto the response. The addition can
/// never turn a failure into a different outcome.
///
/// Unlike AuthzChallengeError's UMA ticket, nothing here is sensitive
/// (CONTRACT.md §28.8): the challenge names no credential, so — unlike the
/// UMA challenge — it is fine to let it show up in what() and in a log line.
class AuthChallengeError : public AuthError {
public:
    AuthChallengeError(const std::string& message, std::string challenge)
        : AuthError(message), challenge_(std::move(challenge)) {}

    /// The formatted `WWW-Authenticate` value. Send it as a header.
    const std::string& challenge() const noexcept { return challenge_; }

private:
    std::string challenge_;
};

/// Transport-level failure: connection refused, timeout, TLS error, DNS failure,
/// malformed request (400), rate-limit (408/429) or server error (5xx).
/// Carries the underlying transport cause string.
class NetworkError : public AxiamError {
public:
    explicit NetworkError(const std::string& message)
        : AxiamError(message), cause_(message) {}

    NetworkError(const std::string& message, std::string cause)
        : AxiamError(message), cause_(std::move(cause)) {}

    /// The underlying OS / transport error that triggered this failure.
    const std::string& cause() const noexcept { return cause_; }

private:
    std::string cause_;
};

}  // namespace axiam
