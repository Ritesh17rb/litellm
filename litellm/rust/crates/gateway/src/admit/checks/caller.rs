use litellm_gateway_auth_core::{Credential, Holder, Named, Team, Via, record::ProjectRecord};

use super::{Admit, Authentication, Reason, Refused};
use crate::host::{
    NativeRows,
    auth::{unserved, unserved_membership, unserved_org, unserved_project, unserved_user},
};

/// Each caller the core hands back is matched by name, with no catch-all, so a caller the native
/// host learns to serve does not compile here until it is named native or not. A credential the
/// core did not authenticate is over the error's name. A key that holds a team, owner,
/// organization or project stays with Python over the first unserved column or association.
pub(super) fn caller(_: &Admit, authentication: &Authentication) -> Option<Reason> {
    match authentication {
        Ok(caller) => match &caller.credential {
            Credential::MasterKey => None,
            Credential::Key {
                via: Via::OwnToken, ..
            } => {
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
            }
            Credential::Key {
                via: Via::MappedJwt(_),
                ..
            }
            | Credential::Jwt { .. } => Some(Reason::new(Refused::Credential, "not_native")),
        },
        Err(error) => Some(Reason::new(
            Refused::Credential,
            <&'static str>::from(error),
        )),
    }
}

/// What keeps a key's holder with Python, if it holds a team or an owner.
fn charged(holder: &Holder<NativeRows>) -> Option<&'static str> {
    let team = holder.team();
    let user = holder.user();
    team.and_then(unserved_column)
        .or_else(|| user.and_then(Named::stored).and_then(unserved_user))
        .or_else(|| holder.membership().and_then(unserved_membership))
        .or_else(|| team.map(|_| "team"))
        .or_else(|| user.map(|_| "user"))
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

#[cfg(test)]
mod tests {
    use litellm_config::{Config, LitellmRole};
    use litellm_gateway_auth::Authenticated;
    use litellm_gateway_auth_core::{Affiliation, Caller, JwtActor, JwtStamp};
    use rstest::rstest;

    use super::*;
    use crate::host::{NativeRows, auth::Key};

    fn stamp() -> JwtStamp {
        JwtStamp {
            claims: serde_json::Map::new(),
            user_email: None,
        }
    }

    fn mapped_key() -> Credential<NativeRows> {
        Credential::Key {
            key: Key::stored("stored"),
            via: Via::MappedJwt(stamp()),
        }
    }

    fn jwt() -> Credential<NativeRows> {
        Credential::Jwt {
            jwt: stamp(),
            actor: JwtActor::User {
                role: LitellmRole::InternalUser,
            },
        }
    }

    #[rstest]
    #[case::a_key_a_jwt_maps_to(mapped_key())]
    #[case::a_jwt(jwt())]
    fn a_caller_no_native_route_serves_yet_goes_to_python(
        #[case] credential: Credential<NativeRows>,
    ) {
        let config = Config::from_yaml("general_settings:\n  master_key: gateway-key\n").unwrap();
        let authentication: Authentication = Ok(Authenticated::from(Caller {
            credential,
            affiliation: Affiliation::nobody(),
            end_user: None,
        }));

        let reason = caller(&Admit::over(&config, vec![]), &authentication);

        assert_eq!(reason, Some(Reason::new(Refused::Credential, "not_native")));
    }
}
