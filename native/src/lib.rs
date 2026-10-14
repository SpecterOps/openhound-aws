//! Generic IAM policy evaluation for bounded requests prepared by DuckDB.
//!
//! DuckDB owns resource discovery, candidate routing, and compact numeric IDs.
//! Python streams one resource partition at a time across the extension boundary.
//! This module parses the shared policy programs once per batch, evaluates each
//! request without service-specific branches, and returns a dense state vector
//! plus sparse evidence references for Conditional results.
//!
//! A request passes through the IAM scopes in this order:
//! identity policy, permission boundary, organization policies (SCP/RCP),
//! resource policy, and an optional independent authorization source. Request
//! flags decide whether a scope is a deny-only filter or must also contain an
//! Allow. A definite Deny stops evaluation. Unknown selectors or conditions do
//! not trigger Python reevaluation; their statement indexes are returned so
//! Python can reconstruct graph evidence from the original program payloads.

use std::collections::HashMap;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;
use serde::Deserialize;
use serde_json::Value;
use wildmatch::WildMatch;

// These values are part of the Python extension contract. Keep them aligned
// with permissions/native_evaluation.py and the SQL native handoff macros.
const DENIED: u8 = 0;
const ALLOWED: u8 = 1;
const CONDITIONAL: u8 = 2;
const NO_PROGRAM: u32 = u32::MAX;

const IDENTITY_EVIDENCE: u8 = 0;
const BOUNDARY_EVIDENCE: u8 = 1;
const SCP_EVIDENCE: u8 = 2;
const RCP_EVIDENCE: u8 = 3;
const RESOURCE_EVIDENCE: u8 = 4;
const SOURCE_EVIDENCE: u8 = 5;

// (source kind, statement/source index, unresolved Resource selector,
// condition resolved true from collected context).
type EvidenceReference = (u8, u32, bool, bool);
// Required evidence and alternative Allow evidence for one IAM scope.
type ScopeEvidence = (Vec<EvidenceReference>, Vec<EvidenceReference>);
type ConditionalEvidence = Vec<ScopeEvidence>;

fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Three-valued matching preserves uncertainty for graph evidence.
///
/// Unknown means the available collection context cannot decide the selector
/// or condition. It is neither an implicit Allow nor an implicit Deny.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchResult {
    True,
    False,
    Unknown,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum PrincipalBlock {
    All(String),
    Typed(HashMap<String, OneOrMany>),
}

impl PrincipalBlock {
    fn aws_values(&self) -> &[String] {
        match self {
            Self::All(value) => std::slice::from_ref(value),
            Self::Typed(values) => values.get("AWS").map_or(&[], OneOrMany::values),
        }
    }
}

impl OneOrMany {
    fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone)]
struct ActionMatchers {
    patterns: Vec<WildMatch>,
}

impl ActionMatchers {
    fn matches(&self, value: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.matches(value))
    }
}

impl<'de> Deserialize<'de> for ActionMatchers {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let selectors = OneOrMany::deserialize(deserializer)?;
        Ok(Self {
            patterns: selectors
                .values()
                .iter()
                .map(|selector| WildMatch::new(&selector.to_lowercase()))
                .collect(),
        })
    }
}

#[derive(Clone)]
enum ResourceMatcher {
    Static(WildMatch),
    Dynamic(String),
}

#[derive(Clone)]
struct ResourceMatchers {
    patterns: Vec<ResourceMatcher>,
}

impl<'de> Deserialize<'de> for ResourceMatchers {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let selectors = OneOrMany::deserialize(deserializer)?;
        Ok(Self {
            patterns: selectors
                .values()
                .iter()
                .map(|selector| {
                    if selector.contains("${") {
                        ResourceMatcher::Dynamic(selector.clone())
                    } else {
                        ResourceMatcher::Static(WildMatch::new(selector))
                    }
                })
                .collect(),
        })
    }
}

#[derive(Clone, Deserialize)]
struct Statement {
    #[serde(rename = "Effect")]
    effect: String,
    #[serde(rename = "Action")]
    action: Option<ActionMatchers>,
    #[serde(rename = "NotAction")]
    not_action: Option<ActionMatchers>,
    #[serde(rename = "Resource")]
    resource: Option<ResourceMatchers>,
    #[serde(rename = "NotResource")]
    not_resource: Option<ResourceMatchers>,
    #[serde(rename = "Principal")]
    principal: Option<PrincipalBlock>,
    #[serde(rename = "NotPrincipal")]
    not_principal: Option<PrincipalBlock>,
    #[serde(
        rename = "Condition",
        default,
        deserialize_with = "deserialize_default_on_null"
    )]
    conditions: HashMap<String, HashMap<String, Value>>,
}

#[derive(Clone, Deserialize)]
struct StatementRow {
    evaluation_type: String,
    evaluation_scope: String,
    #[serde(default)]
    policy_version: Option<String>,
    statement: Statement,
}

#[derive(Clone, Default, Deserialize)]
struct EvaluationContext {
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    values: HashMap<String, Option<Vec<String>>>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    principal_tags: HashMap<String, Vec<String>>,
    #[serde(default)]
    principal_tags_known: bool,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    resource_tags: HashMap<String, Vec<String>>,
    #[serde(default)]
    resource_tags_known: bool,
}

impl EvaluationContext {
    fn value(&self, key: &str) -> Option<&[String]> {
        self.values.get(key).and_then(Option::as_deref)
    }
}

struct RequestContext<'a> {
    principal: &'a EvaluationContext,
    resource: &'a EvaluationContext,
}

impl RequestContext<'_> {
    fn get(&self, key: &str) -> Option<&[String]> {
        let normalized = key.to_lowercase();
        // A known tag map distinguishes an absent tag (empty slice) from a tag
        // collection that was not available (None/Unknown).
        if let Some(tag) = normalized.strip_prefix("aws:principaltag/") {
            return self
                .principal
                .principal_tags
                .get(tag)
                .map(Vec::as_slice)
                .or_else(|| self.principal.principal_tags_known.then_some(&[]));
        }
        if let Some(tag) = normalized
            .strip_prefix("aws:resourcetag/")
            .or_else(|| normalized.strip_prefix("ec2:resourcetag/"))
        {
            return self
                .resource
                .resource_tags
                .get(tag)
                .map(Vec::as_slice)
                .or_else(|| self.resource.resource_tags_known.then_some(&[]));
        }
        if normalized == "ec2:managedresourceoperator" {
            return self.resource.resource_tags_known.then_some(&[]);
        }
        // Native KMS permission requests model direct calls. `kms:ViaService`
        // is populated only when an integrated AWS service forwards the
        // request, so it is known absent here rather than unknown.
        if normalized == "kms:viaservice" {
            return Some(&[]);
        }
        // Resource-specific request values take precedence over principal
        // values when both programs provide the same condition key.
        if self.resource.values.contains_key(&normalized) {
            self.resource.value(&normalized)
        } else {
            self.principal.value(&normalized)
        }
    }
}

#[derive(Clone, Deserialize)]
/// Statements and principal context shared by every request for one principal.
struct PrincipalProgram {
    principal_arn: String,
    has_boundary: bool,
    context: EvaluationContext,
    identity: Vec<StatementRow>,
    boundary: Vec<StatementRow>,
}

#[derive(Clone, Deserialize)]
/// One deduplicated organization-policy program and its hierarchy scopes.
struct OrganizationProgram {
    scopes: Vec<String>,
    statements: Vec<StatementRow>,
}

#[derive(Clone, Deserialize)]
/// A non-policy Allow source already selected by preprocessing.
struct AuthorizationSource {
    #[serde(default)]
    has_condition: bool,
}

#[derive(Clone, Deserialize)]
/// Resource context and policy data shared by requests in one resource batch.
struct ResourceProgram {
    arn: String,
    context: EvaluationContext,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    resource_policies: Vec<StatementRow>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    authorization_sources: Vec<AuthorizationSource>,
}

/// The result of intersecting one logical IAM policy scope.
struct ScopeDecision {
    allowed: bool,
    evidence: Option<ScopeEvidence>,
}

fn parse_programs<T: for<'de> Deserialize<'de>>(items: Vec<String>) -> PyResult<Vec<T>> {
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| {
            serde_json::from_str(&item).map_err(|error| {
                PyValueError::new_err(format!("invalid program {index}: {error}"))
            })
        })
        .collect()
}

fn wildcard_match(value: &str, selector: &str) -> bool {
    WildMatch::new(selector).matches(value)
}

fn action_selector_result(
    value: &str,
    positive: Option<&ActionMatchers>,
    negative: Option<&ActionMatchers>,
) -> MatchResult {
    if let Some(selectors) = positive {
        if selectors.matches(value) {
            return MatchResult::True;
        }
        return MatchResult::False;
    }
    if let Some(selectors) = negative {
        if selectors.matches(value) {
            return MatchResult::False;
        }
        return MatchResult::True;
    }
    MatchResult::True
}

fn principal_account_id(principal_arn: &str) -> Option<&str> {
    let mut parts = principal_arn.split(':');
    (parts.next() == Some("arn"))
        .then(|| parts.nth(3))
        .flatten()
        .filter(|account_id| !account_id.is_empty())
}

fn principal_selector_matches(principal_arn: &str, selector: &str) -> bool {
    if selector == "*" || selector == principal_arn {
        return true;
    }
    let account_id = principal_account_id(principal_arn);
    if selector.len() == 12 && selector.bytes().all(|value| value.is_ascii_digit()) {
        return account_id == Some(selector);
    }
    selector.ends_with(":root") && principal_account_id(selector) == account_id
}

fn principal_selector_result(
    principal_arn: &str,
    positive: Option<&PrincipalBlock>,
    negative: Option<&PrincipalBlock>,
) -> MatchResult {
    if let Some(selectors) = positive {
        return if selectors
            .aws_values()
            .iter()
            .any(|selector| principal_selector_matches(principal_arn, selector))
        {
            MatchResult::True
        } else {
            MatchResult::False
        };
    }
    if let Some(selectors) = negative {
        return if selectors
            .aws_values()
            .iter()
            .any(|selector| principal_selector_matches(principal_arn, selector))
        {
            MatchResult::False
        } else {
            MatchResult::True
        };
    }
    MatchResult::False
}

fn resolve_policy_value(value: &str, context: &RequestContext<'_>) -> Option<Vec<String>> {
    let mut resolved = vec![value.to_owned()];
    loop {
        let Some(start) = resolved.first().and_then(|item| item.find("${")) else {
            return Some(resolved);
        };
        let Some(relative_end) = resolved[0][start + 2..].find('}') else {
            return Some(resolved);
        };
        let end = start + 2 + relative_end;
        let expression = resolved[0][start + 2..end].trim();
        let replacements: Vec<String> = match expression {
            "$" => vec!["$".to_owned()],
            "*" => vec!["*".to_owned()],
            "?" => vec!["?".to_owned()],
            _ => {
                let (key, default) = expression
                    .split_once(',')
                    .map_or((expression, None), |(key, default)| {
                        let trimmed = default.trim();
                        let unquoted = if trimmed.len() >= 2
                            && matches!(trimmed.as_bytes()[0], b'\'' | b'"')
                            && trimmed.as_bytes()[0] == trimmed.as_bytes()[trimmed.len() - 1]
                        {
                            &trimmed[1..trimmed.len() - 1]
                        } else {
                            trimmed
                        };
                        (key.trim(), Some(unquoted))
                    });
                match context.get(key.trim()) {
                    Some(values) if !values.is_empty() => values.to_vec(),
                    Some(_) => default.map_or_else(Vec::new, |item| vec![item.to_owned()]),
                    None => match default {
                        Some(item) => vec![item.to_owned()],
                        None => return None,
                    },
                }
            }
        };
        if replacements.is_empty() {
            return Some(Vec::new());
        }
        let token_end = end + 1;
        resolved = resolved
            .into_iter()
            .flat_map(|item| {
                replacements.iter().map(move |replacement| {
                    format!("{}{}{}", &item[..start], replacement, &item[token_end..])
                })
            })
            .collect();
    }
}

fn resolve_resource_selector(
    selector: &str,
    context: &RequestContext<'_>,
    variables_enabled: bool,
) -> Option<Vec<String>> {
    if !variables_enabled || !selector.contains("${") {
        return Some(vec![selector.to_owned()]);
    }
    let parts: Vec<&str> = selector.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" {
        return Some(vec![selector.to_owned()]);
    }
    resolve_policy_value(parts[5], context).map(|resources| {
        resources
            .into_iter()
            .map(|resource| format!("{}:{}:{}:{}:{}:{resource}", parts[0], parts[1], parts[2], parts[3], parts[4]))
            .collect()
    })
}

fn resource_selector_result(
    value: &str,
    positive: Option<&ResourceMatchers>,
    negative: Option<&ResourceMatchers>,
    context: &RequestContext<'_>,
    variables_enabled: bool,
) -> MatchResult {
    fn matches(
        value: &str,
        selectors: &ResourceMatchers,
        context: &RequestContext<'_>,
        variables_enabled: bool,
    ) -> MatchResult {
        let mut unknown = false;
        for selector in &selectors.patterns {
            match selector {
                ResourceMatcher::Static(pattern) if pattern.matches(value) => {
                    return MatchResult::True;
                }
                ResourceMatcher::Static(_) => {}
                ResourceMatcher::Dynamic(selector) => {
                    match resolve_resource_selector(selector, context, variables_enabled) {
                        Some(resolved)
                            if resolved.iter().any(|item| wildcard_match(value, item)) =>
                        {
                            return MatchResult::True;
                        }
                        Some(_) => {}
                        None => unknown = true,
                    }
                }
            }
        }
        if unknown {
            MatchResult::Unknown
        } else {
            MatchResult::False
        }
    }

    if let Some(selectors) = positive {
        return matches(value, selectors, context, variables_enabled);
    }
    if let Some(selectors) = negative {
        return match matches(value, selectors, context, variables_enabled) {
            MatchResult::True => MatchResult::False,
            MatchResult::False => MatchResult::True,
            MatchResult::Unknown => MatchResult::Unknown,
        };
    }
    MatchResult::True
}

fn json_strings(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(item) => Some(vec![item.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn value_matches(operator: &str, actual: &str, expected: &[String]) -> Option<bool> {
    let actual_folded = actual.to_lowercase();
    match operator {
        "StringEquals" | "ArnEquals" => Some(expected.iter().any(|value| actual == value)),
        "StringNotEquals" | "ArnNotEquals" => {
            Some(expected.iter().all(|value| actual != value))
        }
        "StringEqualsIgnoreCase" => Some(
            expected
                .iter()
                .any(|value| actual_folded == value.to_lowercase()),
        ),
        "StringNotEqualsIgnoreCase" => Some(
            expected
                .iter()
                .all(|value| actual_folded != value.to_lowercase()),
        ),
        "StringLike" | "ArnLike" => Some(
            expected
                .iter()
                .any(|pattern| wildcard_match(actual, pattern)),
        ),
        "StringNotLike" | "ArnNotLike" => Some(
            expected
                .iter()
                .all(|pattern| !wildcard_match(actual, pattern)),
        ),
        "Bool" => Some(
            expected
                .iter()
                .any(|value| actual_folded == value.to_lowercase()),
        ),
        _ => None,
    }
}

fn evaluate_condition(
    operator_name: &str,
    patterns: &HashMap<String, Value>,
    context: &RequestContext<'_>,
    variables_enabled: bool,
) -> MatchResult {
    let (modifier, mut operator) = match operator_name.split_once(':') {
        Some(("ForAnyValue" | "ForAllValues", operator)) => {
            (operator_name.split_once(':').map(|part| part.0), operator)
        }
        _ => (None, operator_name),
    };
    let if_exists = operator.ends_with("IfExists");
    if if_exists {
        operator = operator.strip_suffix("IfExists").unwrap_or(operator);
    }
    let supported = matches!(
        operator,
        "StringEquals"
            | "StringNotEquals"
            | "StringEqualsIgnoreCase"
            | "StringNotEqualsIgnoreCase"
            | "StringLike"
            | "StringNotLike"
            | "ArnEquals"
            | "ArnNotEquals"
            | "ArnLike"
            | "ArnNotLike"
            | "Bool"
            | "Null"
    );
    if !supported {
        return MatchResult::Unknown;
    }

    let mut result = MatchResult::True;
    for (key, raw_expected) in patterns {
        let Some(raw_values) = json_strings(raw_expected) else {
            return MatchResult::False;
        };
        let expected = if variables_enabled {
            let resolved = raw_values
                .iter()
                .map(|value| resolve_policy_value(value, context))
                .collect::<Option<Vec<_>>>();
            let Some(resolved) = resolved else {
                result = MatchResult::Unknown;
                continue;
            };
            resolved.into_iter().flatten().collect()
        } else {
            raw_values
        };
        let Some(actual) = context.get(key) else {
            result = MatchResult::Unknown;
            continue;
        };
        if actual.is_empty() {
            let matches = if operator == "Null" {
                expected.iter().any(|value| value.eq_ignore_ascii_case("true"))
            } else if if_exists || modifier == Some("ForAllValues") {
                true
            } else if modifier == Some("ForAnyValue") {
                false
            } else {
                matches!(
                    operator,
                    "StringNotEquals"
                        | "StringNotEqualsIgnoreCase"
                        | "StringNotLike"
                        | "ArnNotEquals"
                        | "ArnNotLike"
                )
            };
            if !matches {
                return MatchResult::False;
            }
            continue;
        }
        let matches = if operator == "Null" {
            expected
                .iter()
                .any(|value| value.eq_ignore_ascii_case("false"))
        } else {
            let Some(values) = actual
                .iter()
                .map(|value| value_matches(operator, value, &expected))
                .collect::<Option<Vec<_>>>()
            else {
                return MatchResult::False;
            };
            if modifier == Some("ForAllValues") {
                values.iter().all(|value| *value)
            } else {
                values.iter().any(|value| *value)
            }
        };
        if !matches {
            return MatchResult::False;
        }
    }
    result
}

fn evaluate_conditions(
    statement: &Statement,
    context: &RequestContext<'_>,
    variables_enabled: bool,
) -> MatchResult {
    let mut result = MatchResult::True;
    for (operator, patterns) in &statement.conditions {
        match evaluate_condition(operator, patterns, context, variables_enabled) {
            MatchResult::False => return MatchResult::False,
            MatchResult::Unknown => result = MatchResult::Unknown,
            MatchResult::True => {}
        }
    }
    result
}

/// Evaluate one policy scope as either a deny filter or an allow-list.
///
/// `require_allow` selects the IAM role of the scope. When false, the scope
/// starts allowed and only matching Denies can reject it. When true, at least
/// one matching Allow is also required. `match_principal` is enabled for
/// resource policies, whose Principal/NotPrincipal selectors participate in
/// statement applicability.
fn evaluate_scope<'a>(
    rows: impl Iterator<Item = (usize, &'a StatementRow)>,
    evidence_source: u8,
    action: &str,
    resource_arn: &str,
    principal_arn: &str,
    context: &RequestContext<'_>,
    require_allow: bool,
    match_principal: bool,
) -> ScopeDecision {
    let mut has_allow = !require_allow;
    let mut has_evidence_free_allow = !require_allow;
    let mut required_evidence = Vec::new();
    let mut allow_alternatives = Vec::new();

    for (statement_index, row) in rows {
        let variables_enabled = row.policy_version.as_deref() == Some("2012-10-17");
        let statement = &row.statement;
        if match_principal
            && principal_selector_result(
                principal_arn,
                statement.principal.as_ref(),
                statement.not_principal.as_ref(),
            ) == MatchResult::False
        {
            continue;
        }
        if action_selector_result(
            action,
            statement.action.as_ref(),
            statement.not_action.as_ref(),
        ) == MatchResult::False
        {
            continue;
        }
        let resource = resource_selector_result(
            resource_arn,
            statement.resource.as_ref(),
            statement.not_resource.as_ref(),
            context,
            variables_enabled,
        );
        if resource == MatchResult::False {
            continue;
        }
        let mut condition = evaluate_conditions(&statement, context, variables_enabled);
        if resource == MatchResult::Unknown
            && matches!(condition, MatchResult::True | MatchResult::Unknown)
        {
            condition = MatchResult::Unknown;
        }
        if statement.effect.eq_ignore_ascii_case("deny") {
            // A definite explicit Deny dominates every Allow and needs no
            // evidence because the request will not become a graph edge.
            if condition == MatchResult::True {
                return ScopeDecision {
                    allowed: false,
                    evidence: None,
                };
            }
            if condition == MatchResult::Unknown {
                // An unresolved Deny is required evidence on a conditional
                // edge: the edge is traversable only if this Deny does not hold.
                required_evidence.push((
                    evidence_source,
                    statement_index as u32,
                    resource == MatchResult::Unknown,
                    false,
                ));
            }
        } else if statement.effect.eq_ignore_ascii_case("allow") {
            if condition == MatchResult::True {
                has_allow = true;
                if row.evaluation_type == "role_trust"
                    && !statement.conditions.is_empty()
                {
                    // Resolved role-trust conditions remain useful relationship
                    // evidence. Preserve them unless an unconditional trust Allow
                    // satisfies the same scope.
                    allow_alternatives.push((
                        evidence_source,
                        statement_index as u32,
                        false,
                        true,
                    ));
                } else {
                    has_evidence_free_allow = true;
                }
            } else if condition == MatchResult::Unknown {
                // When this scope requires an Allow, unresolved Allows are
                // alternatives: any one of them may satisfy the scope.
                has_allow = true;
                allow_alternatives.push((
                    evidence_source,
                    statement_index as u32,
                    resource == MatchResult::Unknown,
                    false,
                ));
            }
        }
    }

    // Definite Allows normally need no evidence. Resolved role-trust conditions
    // remain graph evidence. Unknown Denies always do; unknown Allows matter only
    // when no evidence-free Allow satisfied a required scope.
    let evidence = if !has_allow {
        None
    } else if !required_evidence.is_empty()
        || (require_allow
            && !has_evidence_free_allow
            && !allow_alternatives.is_empty())
    {
        Some((
            required_evidence,
            if require_allow && !has_evidence_free_allow {
                allow_alternatives
            } else {
                Vec::new()
            },
        ))
    } else {
        None
    };
    ScopeDecision {
        allowed: has_allow,
        evidence,
    }
}

#[pyclass]
/// Immutable principal and organization programs reused across resource batches.
struct NativeEvaluator {
    principals: Vec<PrincipalProgram>,
    organizations: Vec<OrganizationProgram>,
}

#[pymethods]
impl NativeEvaluator {
    #[new]
    fn new(
        principal_programs: Vec<String>,
        organization_programs: Vec<String>,
    ) -> PyResult<Self> {
        // Principal and organization JSON are account-wide and are parsed once
        // when Python begins converting that account.
        Ok(Self {
            principals: parse_programs(principal_programs)?,
            organizations: parse_programs(organization_programs)?,
        })
    }

    fn evaluate_resource_batch_actions(
        &self,
        py: Python<'_>,
        resource_programs: Vec<String>,
        principal_ids: Vec<u32>,
        actions: Vec<String>,
        resource_ids: Vec<u32>,
        scp_program_ids: Vec<u32>,
        rcp_program_ids: Vec<u32>,
        authorization_source_ids: Vec<u32>,
        require_identity_allow: Vec<bool>,
        evaluate_resource_policy: Vec<bool>,
        require_resource_policy_allow: Vec<bool>,
        require_boundary_allow: Vec<bool>,
    ) -> PyResult<(Vec<u8>, Vec<(u32, ConditionalEvidence)>)> {
        // Resource programs are partition-local. Column vectors keep the hot
        // boundary flat and avoid materializing one Python object per request.
        let resources: Vec<ResourceProgram> = parse_programs(resource_programs)?;
        let length = principal_ids.len();
        if [
            actions.len(),
            resource_ids.len(),
            scp_program_ids.len(),
            rcp_program_ids.len(),
            authorization_source_ids.len(),
            require_identity_allow.len(),
            evaluate_resource_policy.len(),
            require_resource_policy_allow.len(),
            require_boundary_allow.len(),
        ]
        .iter()
        .any(|item| *item != length)
        {
            return Err(PyValueError::new_err("request columns have different lengths"));
        }
        // Release the GIL while Rayon evaluates fixed-size chunks. Collecting
        // chunk results in start order preserves alignment with the input rows.
        const CHUNK_SIZE: usize = 1024;
        let chunk_starts: Vec<usize> = (0..length).step_by(CHUNK_SIZE).collect();
        let results = py.detach(|| {
            chunk_starts
                .into_par_iter()
                .map(|start| -> Result<_, PyErr> {
                    let end = (start + CHUNK_SIZE).min(length);
                    let mut states = Vec::with_capacity(end - start);
                    let mut conditional_evidence = Vec::new();
                    for index in start..end {
                        let (state, evidence) = self.evaluate_one(
                            &resources,
                            principal_ids[index],
                            &actions[index],
                            resource_ids[index],
                            scp_program_ids[index],
                            rcp_program_ids[index],
                            authorization_source_ids[index],
                            require_identity_allow[index],
                            evaluate_resource_policy[index],
                            require_resource_policy_allow[index],
                            require_boundary_allow[index],
                        )?;
                        states.push(state);
                        if state == CONDITIONAL {
                            // Evidence is sparse: denied and unconditional
                            // requests return only their byte in `states`.
                            conditional_evidence.push((index as u32, evidence));
                        }
                    }
                    Ok((states, conditional_evidence))
                })
                .collect::<Result<Vec<_>, _>>()
        })?;
        let mut states = Vec::with_capacity(length);
        let mut conditional_evidence = Vec::new();
        for (chunk_states, chunk_evidence) in results {
            states.extend(chunk_states);
            conditional_evidence.extend(chunk_evidence);
        }
        Ok((states, conditional_evidence))
    }
}

impl NativeEvaluator {
    fn evaluate_one(
        &self,
        resources: &[ResourceProgram],
        principal_id: u32,
        action: &str,
        resource_id: u32,
        scp_program_id: u32,
        rcp_program_id: u32,
        authorization_source_id: u32,
        require_identity_allow: bool,
        evaluate_resource_policy: bool,
        require_resource_policy_allow: bool,
        require_boundary_allow: bool,
    ) -> Result<(u8, ConditionalEvidence), PyErr> {
        let principal = self
            .principals
            .get(principal_id as usize)
            .ok_or_else(|| PyValueError::new_err("unknown principal ID"))?;
        let resource = resources
            .get(resource_id as usize)
            .ok_or_else(|| PyValueError::new_err("unknown resource ID"))?;
        let action = action.to_lowercase();
        let context = RequestContext {
            principal: &principal.context,
            resource: &resource.context,
        };
        let mut evidence = Vec::new();

        // Phase 1: identity policy supplies the normal Allow and always applies
        // explicit Denies. Independent authorization sources set
        // `require_identity_allow` false, turning this into a deny-only scope.
        //
        // Phase 2: a permissions boundary is a principal ceiling. It requires
        // its own Allow for identity authorization, or when an independent
        // source explicitly requires the boundary ceiling.
        for decision in [
            evaluate_scope(
                principal.identity.iter().enumerate(),
                IDENTITY_EVIDENCE,
                &action,
                &resource.arn,
                &principal.principal_arn,
                &context,
                require_identity_allow,
                false,
            ),
            evaluate_scope(
                principal.boundary.iter().enumerate(),
                BOUNDARY_EVIDENCE,
                &action,
                &resource.arn,
                &principal.principal_arn,
                &context,
                principal.has_boundary
                    && (require_boundary_allow || require_identity_allow),
                false,
            ),
        ] {
            if !decision.allowed {
                return Ok((DENIED, Vec::new()));
            }
            if let Some(scope_evidence) = decision.evidence {
                evidence.push(scope_evidence);
            }
        }

        // Phase 3: every organization hierarchy scope is an independent
        // allow-list. A request must survive every selected SCP/RCP scope.
        // AWS service-linked roles are exempt from these organization policies.
        if !principal.principal_arn.contains(":role/aws-service-role/") {
            for (program_id, evidence_source) in [
                (scp_program_id, SCP_EVIDENCE),
                (rcp_program_id, RCP_EVIDENCE),
            ] {
                if program_id == NO_PROGRAM {
                    continue;
                }
                let program = self
                    .organizations
                    .get(program_id as usize)
                    .ok_or_else(|| PyValueError::new_err("unknown organization program ID"))?;
                for scope in &program.scopes {
                    let decision = evaluate_scope(
                        program
                            .statements
                            .iter()
                            .enumerate()
                            .filter(|(_, row)| row.evaluation_scope == scope.as_str()),
                        evidence_source,
                        &action,
                        &resource.arn,
                        &principal.principal_arn,
                        &context,
                        true,
                        false,
                    );
                    if !decision.allowed {
                        return Ok((DENIED, Vec::new()));
                    }
                    if let Some(scope_evidence) = decision.evidence {
                        evidence.push(scope_evidence);
                    }
                }
            }
        }

        // Phase 4: request metadata selects resource-policy participation and
        // whether an Allow is mandatory. Principal matching is enabled only
        // here; the evaluator remains unaware of the AWS service/resource type.
        if evaluate_resource_policy {
            let decision = evaluate_scope(
                resource.resource_policies.iter().enumerate(),
                RESOURCE_EVIDENCE,
                &action,
                &resource.arn,
                &principal.principal_arn,
                &context,
                require_resource_policy_allow,
                true,
            );
            if !decision.allowed {
                return Ok((DENIED, Vec::new()));
            }
            if let Some(scope_evidence) = decision.evidence {
                evidence.push(scope_evidence);
            }
        }

        // Phase 5: preprocessing may attach a non-policy independent source
        // (currently used for sources such as grants). Its Allow is already
        // represented by the request; unresolved source constraints are kept as
        // evidence so Python can project them without reevaluating the source.
        if authorization_source_id != NO_PROGRAM {
            let source = resource
                .authorization_sources
                .get(authorization_source_id as usize)
                .ok_or_else(|| PyValueError::new_err("unknown authorization source ID"))?;
            if source.has_condition {
                evidence.push((
                    vec![(SOURCE_EVIDENCE, authorization_source_id, false, false)],
                    Vec::new(),
                ));
            }
        }

        // Conditional and Allowed are both authorization successes. The
        // distinction tells Python whether it must rehydrate evidence.
        Ok(if evidence.is_empty() {
            (ALLOWED, evidence)
        } else {
            (CONDITIONAL, evidence)
        })
    }
}

#[pymodule]
fn native_policy_evaluator(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeEvaluator>()?;
    module.add("DENIED", DENIED)?;
    module.add("ALLOWED", ALLOWED)?;
    module.add("CONDITIONAL", CONDITIONAL)?;
    module.add("NO_PROGRAM", NO_PROGRAM)?;
    module.add("IDENTITY_EVIDENCE", IDENTITY_EVIDENCE)?;
    module.add("BOUNDARY_EVIDENCE", BOUNDARY_EVIDENCE)?;
    module.add("SCP_EVIDENCE", SCP_EVIDENCE)?;
    module.add("RCP_EVIDENCE", RCP_EVIDENCE)?;
    module.add("RESOURCE_EVIDENCE", RESOURCE_EVIDENCE)?;
    module.add("SOURCE_EVIDENCE", SOURCE_EVIDENCE)?;
    Ok(())
}
