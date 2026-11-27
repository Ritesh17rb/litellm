use axum::http::request::Parts;
use litellm_config::GeneralSettings;
use litellm_gateway_auth_core::{Credential, Holder, Named, Team, Via, record::ProjectRecord};

use super::{Admit, Authentication, Reason, Refused, head::TEAM_HEADER};
use crate::host::{
    NativeRows,
    auth::{unserved, unserved_membership, unserved_org, unserved_project, unserved_user},
};

/// Each caller the core hands back is matched by name, with no catch-all, so a caller the native
/// host learns to serve does not compile here until it is named native or not. A credential the
/// core did not authenticate is over the error's name. A JWT's body is read before auth so the
/// core can decide on its model. A key that holds a team, owner, organization or project stays
/// with Python over the first unserved column or association. This also applies to mapped keys.
/// Python resolves a JWT customer claim after auth and applies its budgets and models. A key
/// that sends the team header also stays with Python, which reads that header after auth.
/// A JWT whose caller belongs to a team or names a user is served, unless its team or its user
/// holds a column nothing native reads yet, which it goes to Python over.
pub(super) fn caller(
    admit: &Admit,
    request: &Parts,
    authentication: &Authentication,
) -> Option<Reason> {
    let team_header = || {
        request
            .headers
            .contains_key(TEAM_HEADER)
            .then(|| Reason::new(Refused::Headers, TEAM_HEADER))
    };
    let scope_mappings = || {
        scope_mappings_enforced(&admit.config.general_settings)
            .then(|| Reason::new(Refused::Settings, "enforce_scope_based_access"))
    };
    match authentication {
        Ok(caller) => {
            let key_team = || {
                let project = caller.affiliation.project.as_ref();
                charged(&caller.affiliation.holder)
                    .or_else(|| {
                        caller.affiliation.org.as_ref().map(|org| {
                            org.stored()
                                .and_then(unserved_org)
                                .unwrap_or("organization")
                        })
                    })
                    .or_else(|| {
                        project.map(|project| unserved_project_column(project).unwrap_or("project"))
                    })
                    .map(|over| Reason::new(Refused::Credential, over))
            };
            match &caller.credential {
                Credential::MasterKey => team_header(),
                Credential::Key {
                    via: Via::OwnToken, ..
                } => team_header().or_else(key_team),
                Credential::Key {
                    via: Via::MappedJwt(_),
                    ..
                } => team_header()
                    .or_else(key_team)
                    .or_else(scope_mappings)
                    .or_else(|| customer_claims(admit)),
                Credential::Jwt { .. } => customer_claims(admit).or_else(|| {
                    let column = unserved_held(&caller.affiliation.holder)?;
                    Some(Reason::new(Refused::Credential, column))
                }),
            }
        }
        Err(error) => Some(Reason::new(
            Refused::Credential,
            <&'static str>::from(error),
        )),
    }
}

/// What keeps a key's holder with Python, if it holds a team or an owner.
fn charged(holder: &Holder<NativeRows>) -> Option<&'static str> {
    unserved_held(holder)
        .or_else(|| holder.team().map(|_| "team"))
        .or_else(|| holder.user().map(|_| "user"))
}

/// The first column the holder's team, then its user and membership, holds that nothing native reads yet.
fn unserved_held(holder: &Holder<NativeRows>) -> Option<&'static str> {
    let user = holder.user().and_then(Named::stored);
    holder
        .team()
        .and_then(unserved_column)
        .or_else(|| user.and_then(|user| unserved_user(&user.record)))
        .or_else(|| holder.membership().and_then(unserved_membership))
}

/// The column of the caller's team that keeps the caller with Python. A team no row stands behind
/// holds none. A key's own copy of its team is no row the native app reads, so it is never served.
fn unserved_column(team: &Team<NativeRows>) -> Option<&'static str> {
    match team {
        Team::Row(record) => unserved(record),
        Team::Unstored(_) => None,
        Team::KeyCopy(_) => Some("team"),
    }
}

/// The column of the caller's project that keeps the caller with Python. A project no row stands
/// behind holds none.
fn unserved_project_column(project: &Named<ProjectRecord>) -> Option<&'static str> {
    match project {
        Named::Stored(record) => unserved_project(record),
        Named::Unstored(_) => None,
    }
}

fn scope_mappings_enforced(general: &GeneralSettings) -> bool {
    general.litellm_jwtauth.as_ref().is_some_and(|jwt| {
        jwt.enforce_scope_based_access
            && jwt
                .scope_mappings
                .as_deref()
                .is_some_and(|mappings| !mappings.is_empty())
    })
}

fn customer_claims(admit: &Admit) -> Option<Reason> {
    maps_customer_claims(&admit.config.general_settings)
        .then(|| Reason::new(Refused::Settings, "customer_jwt_fields"))
}

/// `_maps_customer_claims`, over the settings and every issuer.
fn maps_customer_claims(general: &GeneralSettings) -> bool {
    general.litellm_jwtauth.as_ref().is_some_and(|jwt| {
        let by_issuer = jwt
            .issuers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .flat_map(|issuer| {
                [
                    &issuer.customer_org_alias_jwt_field,
                    &issuer.customer_member_id_jwt_field,
                    &issuer.customer_team_id_jwt_field,
                ]
            });
        [
            &jwt.customer_org_alias_jwt_field,
            &jwt.customer_member_id_jwt_field,
            &jwt.customer_team_id_jwt_field,
        ]
        .into_iter()
        .chain(by_issuer)
        .any(Option::is_some)
    })
}

#[cfg(test)]
mod tests {
    use litellm_config::Config;
    use rstest::rstest;

    use super::*;

    fn jwtauth(settings: &str) -> GeneralSettings {
        let yaml = format!("general_settings:\n  litellm_jwtauth:\n{settings}");
        Config::from_yaml(&yaml).unwrap().general_settings
    }

    #[rstest]
    #[case::no_customer_claim("    team_id_jwt_field: team\n", false)]
    #[case::an_org_alias_in_the_settings("    customer_org_alias_jwt_field: customer.org\n", true)]
    #[case::a_member_id_in_the_settings(
        "    customer_member_id_jwt_field: customer.member\n",
        true
    )]
    #[case::a_team_id_in_the_settings("    customer_team_id_jwt_field: customer.team\n", true)]
    #[case::an_org_alias_in_an_issuer(
        "    issuers:\n      - issuer: https://idp.example\n        customer_org_alias_jwt_field: customer.org\n",
        true
    )]
    #[case::a_member_id_in_an_issuer(
        "    issuers:\n      - issuer: https://idp.example\n        customer_member_id_jwt_field: customer.member\n",
        true
    )]
    #[case::a_team_id_in_an_issuer(
        "    issuers:\n      - issuer: https://idp.example\n        customer_team_id_jwt_field: customer.team\n",
        true
    )]
    fn a_config_that_maps_a_customer_claim_is_one_python_resolves(
        #[case] settings: &str,
        #[case] maps: bool,
    ) {
        assert_eq!(maps_customer_claims(&jwtauth(settings)), maps);
    }

    #[rstest]
    #[case::enforced_with_a_mapping(
        "    enforce_scope_based_access: true\n    scope_mappings:\n      - scope: read\n        models: [claude]\n",
        true
    )]
    #[case::a_mapping_that_is_not_enforced(
        "    scope_mappings:\n      - scope: read\n        models: [claude]\n",
        false
    )]
    #[case::enforced_with_no_mappings("    enforce_scope_based_access: true\n", false)]
    #[case::enforced_with_an_empty_list(
        "    enforce_scope_based_access: true\n    scope_mappings: []\n",
        false
    )]
    fn scope_mappings_gate_a_jwt_only_when_enforced_and_listed(
        #[case] settings: &str,
        #[case] enforced: bool,
    ) {
        assert_eq!(scope_mappings_enforced(&jwtauth(settings)), enforced);
    }
}
