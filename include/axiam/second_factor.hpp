// CONTRACT.md §5.2 rule 4 (contract 1.77): proof of a second factor the account already has.
#pragma once

#include <string>
#include <utility>

#include "axiam/sensitive.hpp"

namespace axiam {

/// `factor_proof`: exactly one of a code of the account's authenticator app, or the answer to
/// Client::webauthn_step_up_start() signed by its passkey or security key. Pass it **beside**
/// the first proof (current password or step-up token) when an operation threw
/// SecondFactorRequired. Every proof works once.
class SecondFactorProof {
public:
    /// A code of the authenticator app the account already has.
    static SecondFactorProof totp(Sensitive<std::string> code) {
        return SecondFactorProof(std::move(code), std::string());
    }

    /// `state_token` of the challenge, and the platform's response JSON, verbatim (§24.6a).
    static SecondFactorProof webauthn(Sensitive<std::string> state_token, std::string response) {
        return SecondFactorProof(std::move(state_token), std::move(response));
    }

    /// The wire object as JSON text. Throws AuthError when the response of a webauthn() proof
    /// is not a JSON object, NetworkError when a value is not valid UTF-8.
    Sensitive<std::string> wire_json() const;

private:
    SecondFactorProof(Sensitive<std::string> secret, std::string response)
        : secret_(std::move(secret)), response_(std::move(response)) {}

    Sensitive<std::string> secret_;
    std::string response_;  // empty for totp()
};

}  // namespace axiam
