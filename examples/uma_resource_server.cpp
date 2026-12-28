// uma_resource_server.cpp — UMA 2.0 (CONTRACT.md §20), the RESOURCE-SERVER half
// of the example pair.
//
// The situation: this service holds invoices that belong to *users*, not to
// itself. When someone asks for one, the useful answer is not just "no" — it is
// "not with what you're carrying, and here is where to go and get better". That
// actionable refusal is what UMA adds over plain RBAC.
//
// What this shows, in order:
//
//   0. The service's own session: a SERVICE ACCOUNT signing in with its device
//      certificate (§6.1), whose role grants `authz:check_as`, so it may ask for
//      decisions about other subjects. (login_client_credentials() returns a
//      token without adopting it, so it cannot carry the check below.)
//   1. The PAT — a client-credentials token carrying `uma_protection`. §20.2
//      rule 1 requires a *client* token: a minted ticket is bound to the
//      client_id that minted it, so a user token cannot stand in. This SDK mints
//      no tokens of its own, so the PAT arrives from the environment.
//   2. Register the resource this service guards. The returned id IS the AXIAM
//      resource id — there is no parallel resource store to keep in sync.
//   3. Authenticate the caller's token with a TokenAuthenticator that expects
//      this server's audience AND accepts UMA permission tokens: the challenge
//      below sends callers to fetch an RPT, so the guard has to admit one
//      (CONTRACT.md §10.1 rule 14). An RPT then passes require_access only for
//      the pairs it lists.
//   4. Guard the request with the require_access overload that takes a
//      UmaChallenger, so a denial arrives as an AuthzChallengeError carrying a
//      fresh ticket.
//
// Its counterpart is examples/uma_client.cpp, which consumes that header.
//
// Reads connection details from the environment: AXIAM_BASE_URL,
// AXIAM_TENANT_ID (a UUID: it is compared with the caller token's tenant_id),
// AXIAM_CLIENT_CERT_FILE / AXIAM_CLIENT_KEY_FILE, AXIAM_CA_FILE (optional),
// AXIAM_PAT and AXIAM_CALLER_TOKEN.
//
// Build:  cmake -S . -B build -DAXIAM_BUILD_EXAMPLES=ON && cmake --build build
// Run:    ./build/examples/axiam_example_uma_resource_server

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include <axiam/axiam.hpp>

namespace {

std::string env_or(const char* key, const std::string& fallback) {
    const char* v = std::getenv(key);
    return (v && *v) ? std::string(v) : fallback;
}

/// The PEM file named by `key`, or "" when the variable is unset.
std::string pem_from(const char* key) {
    const std::string path = env_or(key, "");
    if (path.empty()) return {};
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

}  // namespace

int main() {
    const std::string tenant_id = env_or("AXIAM_TENANT_ID", "11111111-1111-1111-1111-111111111111");
    const std::string cert = pem_from("AXIAM_CLIENT_CERT_FILE");
    const std::string key = pem_from("AXIAM_CLIENT_KEY_FILE");
    if (cert.empty() || key.empty()) {
        std::cout << "set AXIAM_CLIENT_CERT_FILE and AXIAM_CLIENT_KEY_FILE to the service "
                     "account's device certificate\n";
        return 0;
    }

    auto builder = axiam::Client::builder();
    builder.base_url(env_or("AXIAM_BASE_URL", "https://localhost:8443"))
        .tenant_id(tenant_id)
        .with_client_cert(cert, key);
    if (const std::string ca = pem_from("AXIAM_CA_FILE"); !ca.empty()) builder.with_custom_ca(ca);
    auto client = builder.build();

    // ---- 0. The service's own session. No decision without one: fail closed. ----
    try {
        client.authenticate_device();
    } catch (const axiam::AxiamError& error) {
        std::cout << "sign-in failed, not serving: " << error.what() << "\n";
        return 1;
    }

    // The caller's guard. It states its audience (an RPT carries `axiam:user`)
    // and, because it sends callers to fetch RPTs, accepts them.
    axiam::AuthenticatorOptions options;
    options.expected_audience = "axiam:user";
    options.accept_permission_tokens = true;
    const axiam::TokenAuthenticator authenticator =
        axiam::make_authenticator(client, tenant_id, options);

    // ---- 1. The PAT ----
    //
    // §20.2 rule 1: a client-credentials token carrying `uma_protection`. Not a
    // user token, and not this client's ambient session — the SDK will not
    // substitute either, and the Protection API would refuse them anyway.
    axiam::Sensitive<std::string> pat(env_or("AXIAM_PAT", "a-protection-api-token"));

    try {
        // ---- 2. Registration ----
        //
        // Registering the same name twice creates two resources, so a real
        // service registers once at provisioning time and stores the id, or
        // reconciles by listing. Inline here because it is the step that shows
        // the returned id is the AXIAM resource id.
        //
        // The declared scopes are the allow-list the permission endpoint
        // validates a ticket request against: a resource registered with none
        // can never appear in a ticket.
        auto registered = client.uma_register_resource(
            pat, "invoice-7", "invoice", {"invoices:read", "invoices:approve"});

        const std::string invoice_id = registered.id.value_or("");
        std::cout << "registered invoice-7 as " << invoice_id << "\n";

        // ---- 3. The challenger ----
        //
        // as_uri names where the caller should redeem the ticket. Read it from
        // the discovery document rather than assembling it by hand — a
        // deployment is free to move its endpoints, which is why UMA ships a
        // discovery document at all.
        auto configuration = client.uma_discover();
        axiam::UmaChallenger challenger{"invoices", configuration.issuer, pat};

        // What a guarded handler does. authenticate() throws (401) on anything
        // it does not accept.
        const std::optional<axiam::AxiamUser> caller =
            authenticator.authenticate(env_or("AXIAM_CALLER_TOKEN", ""));
        if (caller->is_permission_token()) {
            // Reaching here proves only that the token is genuine: what it
            // allows is its permission list, which require_access reads.
            std::cout << "the caller presents an RPT with " << caller->permissions->size()
                      << " permission(s)\n";
        }

        // The load-bearing argument is the challenger. Without it this is the
        // ordinary §11 guard and a denial is a bare AuthzError; with it, the
        // error carries a ticket and the adapter can hand the caller something
        // to act on.
        axiam::require_access(client, caller, "invoices:read", invoice_id, challenger);

        // Reached only when the engine allowed it — including honouring any deny
        // rule, which UMA does not bypass: the ticket minted on a refusal asks
        // for the same action this check just evaluated, so the same grants and
        // denies apply to whatever RPT comes back.
        std::cout << "allowed: the caller may read invoice-7\n";
    } catch (const axiam::AuthzChallengeError& denial) {
        std::cout << "refused with 403\n";
        // The header itself is NOT printed: it carries a live ticket (§20.6),
        // and a credential in a log line is a credential in a log line,
        // 60-second life or not. A real adapter sends it, and nothing else.
        std::cout << "challenge present: " << (denial.challenge().empty() ? "no" : "yes") << "\n";
    } catch (const axiam::AuthzError&) {
        // A denial the Protection API could not be asked about — the challenge
        // is sugar, and losing it changes nothing about the refusal.
        std::cout << "refused with 403 (no challenge available)\n";
    } catch (const axiam::AuthError& error) {
        std::cout << "refused with 401: " << error.what() << "\n";
    } catch (const axiam::AxiamError& error) {
        std::cout << "failed: " << error.what() << "\n";
        return 1;
    }
    return 0;
}
