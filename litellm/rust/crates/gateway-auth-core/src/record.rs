//! The rows a caller belongs to, as the core reads them: one record per entity, holding its id and
//! what its stored row says, and nothing a request or another row adds. A host builds a record
//! from the row it read and decides nothing while it does. A record grows a field with the first
//! rule that reads it, except for the plain values of a team, user, membership, organization,
//! project or end user, which are copied whether or not the gateway uses them. The host refuses a caller whose
//! association holds a column the gateway does not honor.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserRecord {
    pub user_id: String,
    pub user_alias: Option<String>,
    pub user_email: Option<String>,
    pub user_role: Option<String>,
    pub teams: Vec<String>,
    pub team_id: Option<String>,
    pub organization_id: Option<String>,
    pub models: Vec<String>,
    pub limits: MinuteLimits,
    pub max_parallel_requests: Option<i64>,
    pub budget: Budget,
    pub rollover_max_budget: Option<f64>,
    pub rollover_credit: Option<f64>,
    pub budget_duration: Option<String>,
    pub allowed_cache_controls: Vec<String>,
    pub policies: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TeamRecord {
    pub team_id: String,
    pub team_alias: Option<String>,
    /// The models the team may call, which the model rule reads as the team's layer.
    pub models: Vec<String>,
    pub organization_id: Option<String>,
    pub limits: MinuteLimits,
    pub tpd_limit: Option<i64>,
    pub max_parallel_requests: Option<i64>,
    pub budget: Budget,
    pub soft_budget: Option<f64>,
    pub budget_duration: Option<String>,
    pub blocked: bool,
    pub access_group_ids: Vec<String>,
    pub default_team_member_models: Vec<String>,
    pub policies: Vec<String>,
    pub allow_team_guardrail_config: bool,
    pub model_rpm_limit: BTreeMap<String, i64>,
    pub model_tpm_limit: BTreeMap<String, i64>,
    pub priority: Option<String>,
}

/// A user's row in a team.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MembershipRecord {
    pub user_id: String,
    pub team_id: String,
    pub spend: f64,
    pub rollover_credit: Option<f64>,
    pub budget: Option<BudgetRecord>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OrgRecord {
    pub organization_id: String,
    pub organization_alias: Option<String>,
    pub models: Vec<String>,
    pub budget: BudgetRecord,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BudgetRecord {
    pub budget: Budget,
    pub soft_budget: Option<f64>,
    pub limits: MinuteLimits,
    pub tpd_limit: Option<i64>,
    pub max_parallel_requests: Option<i64>,
    pub budget_duration: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProjectRecord {
    pub project_id: String,
    pub project_alias: Option<String>,
    pub team_id: Option<String>,
    pub models: Vec<String>,
    pub blocked: bool,
}

/// The request's end user. `found` is whether it has a row, so a request that names none, or one
/// with no row, reads an empty record.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EndUserRecord {
    pub end_user_id: Option<String>,
    pub found: bool,
    pub blocked: bool,
    pub default_model: Option<String>,
    pub models: Vec<String>,
}

/// The requests and tokens per minute a row allows, `None` where it sets no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinuteLimits {
    pub rpm: Option<i64>,
    pub tpm: Option<i64>,
}

/// The `max_budget` a row holds and what it has spent against it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Budget {
    pub max: Option<f64>,
    pub spend: f64,
}
