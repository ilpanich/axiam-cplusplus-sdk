// Local checks a generated §27 operation runs before any I/O (the generator's
// PRECHECKS table names them). Internal; not installed.

#ifndef AXIAM_MANAGEMENT_CHECKS_HPP
#define AXIAM_MANAGEMENT_CHECKS_HPP

#include <optional>

#include <nlohmann/json.hpp>

#include "axiam/management_models.hpp"
#include "axiam/second_factor.hpp"
#include "axiam/sensitive.hpp"

namespace axiam::management::checks {

/// CONTRACT.md §29.2: `ParseSamlSpMetadata` is `{ metadata_xml }` or
/// `{ metadata_url }` — exactly one. Both, or neither, is refused here with
/// std::invalid_argument (C++'s local ValidationError mapping, §28.7) before
/// any request, rather than sent for the server to refuse.
void parse_sp_metadata_exactly_one(const ParseSamlSpMetadata& body);

/// CONTRACT.md §5.2.3 rule 1: the server answers 400 to an empty `tenant_scope`, and
/// leaving the member out would assign the role for every tenant. An engaged, empty
/// list is therefore refused with std::invalid_argument before any request.
void tenant_scope_not_empty(const AssignRoleToUserRequest& body);
void tenant_scope_not_empty(const AssignRoleToGroupRequest& body);
void tenant_scope_not_empty(const AssignRoleToServiceAccountRequest& body);

/// §5.2 rule 4: the body of users.delete_mfa_method and users.reset_mfa on the own account,
/// or none when no proof was given.
std::optional<nlohmann::json> step_up_body(
    const std::optional<Sensitive<std::string>>& current_password,
    const std::optional<Sensitive<std::string>>& step_up_token,
    const std::optional<SecondFactorProof>& factor_proof);

}  // namespace axiam::management::checks

#endif  // AXIAM_MANAGEMENT_CHECKS_HPP
