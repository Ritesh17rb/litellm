use litellm_gateway_auth_core::{Credential, Holder, Named, Team, record::ProjectRecord};

use super::{Admit, Authentication, Reason, Refused};
use crate::host::{
    NativeRows,
    auth::{unserved, unserved_membership, unserved_org, unserved_project, unserved_user},
};

/// Each caller the core hands back is matched by name, with no catch-all, so a caller the native
/// host learns to serve does not compile here until it is named native or not. A credential the
/// core did not authenticate is over the error's name. A key in a team or with an owner stays
/// with Python: over the first column its team, owner or membership holds that nothing native reads
/// yet, and otherwise over `team` or `user`, since the native spend log charges neither yet. A key
/// in an organization or project stays with Python the same way, after team and owner.
pub(super) fn caller(_: &Admit, authentication: &Authentication) -> Option<Reason> {
    match authentication {
        Ok(caller) => match &caller.credential {
            Credential::MasterKey => None,
            Credential::Key { .. } => {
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
