use litellm_gateway_auth_core::{Credential, Team};

use super::{Admit, Authentication, Reason, Refused};
use crate::host::{NativeRows, auth::unserved};

/// Each caller the core hands back is matched by name, with no catch-all, so a caller the native
/// host learns to serve does not compile here until it is named native or not. A credential the
/// core did not authenticate is over the error's name. A key in a team stays with Python: over
/// the first column its team holds that nothing native reads yet, and otherwise over `team`,
/// since the native spend log charges no team yet.
pub(super) fn caller(_: &Admit, authentication: &Authentication) -> Option<Reason> {
    match authentication {
        Ok(caller) => match &caller.credential {
            Credential::MasterKey => None,
            Credential::Key { .. } => caller.affiliation.holder.team().map(|team| {
                Reason::new(Refused::Credential, unserved_column(team).unwrap_or("team"))
            }),
        },
        Err(error) => Some(Reason::new(
            Refused::Credential,
            <&'static str>::from(error),
        )),
    }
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
