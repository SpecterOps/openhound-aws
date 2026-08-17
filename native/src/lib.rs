use std::collections::HashMap;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;
use serde::Deserialize;
use serde_json::Value;
use wildmatch::WildMatch;

const DENIED: u8 = 0;
const ALLOWED: u8 = 1;
const CONDITIONAL: u8 = 2;
const NO_PROGRAM: u32 = u32::MAX;

fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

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

impl OneOrMany {
    fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Deserialize)]
struct Statement {
    #[serde(rename = "Effect")]
    effect: String,
    #[serde(rename = "Action")]
    action: Option<OneOrMany>,
    #[serde(rename = "NotAction")]
    not_action: Option<OneOrMany>,
    #[serde(rename = "Resource")]
    resource: Option<OneOrMany>,
    #[serde(rename = "NotResource")]
    not_resource: Option<OneOrMany>,
    #[serde(
        rename = "Condition",
        default,
        deserialize_with = "deserialize_default_on_null"
    )]
    conditions: HashMap<String, HashMap<String, Value>>,
}

#[derive(Clone, Deserialize)]
struct StatementRow {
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
    fn get(&self, key: &str) -> Option<&[String]> {
        let normalized = key.to_lowercase();
        if let Some(tag) = normalized.strip_prefix("aws:principaltag/") {
            return self
                .principal_tags
                .get(tag)
                .map(Vec::as_slice)
                .or_else(|| self.principal_tags_known.then_some(&[]));
        }
        if let Some(tag) = normalized
            .strip_prefix("aws:resourcetag/")
            .or_else(|| normalized.strip_prefix("ec2:resourcetag/"))
        {
            return self
                .resource_tags
                .get(tag)
                .map(Vec::as_slice)
                .or_else(|| self.resource_tags_known.then_some(&[]));
        }
        self.values
            .get(&normalized)
            .and_then(Option::as_deref)
    }
}

#[derive(Clone, Deserialize)]
struct PrincipalProgram {
    principal_arn: String,
    has_boundary: bool,
    context: EvaluationContext,
    identity: Vec<StatementRow>,
    boundary: Vec<StatementRow>,
}

#[derive(Clone, Deserialize)]
struct OrganizationProgram {
    scopes: Vec<String>,
    statements: Vec<StatementRow>,
}

#[derive(Clone, Deserialize)]
struct ResourceProgram {
    arn: String,
    context: EvaluationContext,
    #[serde(default)]
    resource_policies: Vec<StatementRow>,
}

struct ScopeDecision {
    allowed: bool,
    conditional: bool,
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

fn wildcard_match(value: &str, selector: &str, ignore_case: bool) -> bool {
    if ignore_case {
        WildMatch::new(selector.to_lowercase().as_str()).matches(value.to_lowercase().as_str())
    } else {
        WildMatch::new(selector).matches(value)
    }
}

fn selector_result(
    value: &str,
    positive: Option<&OneOrMany>,
    negative: Option<&OneOrMany>,
    ignore_case: bool,
) -> MatchResult {
    if let Some(selectors) = positive {
        for selector in selectors.values() {
            if wildcard_match(value, selector, ignore_case) {
                return MatchResult::True;
            }
        }
        return MatchResult::False;
    }
    if let Some(selectors) = negative {
        for selector in selectors.values() {
            if wildcard_match(value, selector, ignore_case) {
                return MatchResult::False;
            }
        }
        return MatchResult::True;
    }
    MatchResult::True
}

fn resolve_policy_value(value: &str, context: &EvaluationContext) -> Option<Vec<String>> {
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
    context: &EvaluationContext,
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
    positive: Option<&OneOrMany>,
    negative: Option<&OneOrMany>,
    context: &EvaluationContext,
    variables_enabled: bool,
) -> MatchResult {
    if let Some(selectors) = positive {
        let mut unknown = false;
        for selector in selectors.values() {
            match resolve_resource_selector(selector, context, variables_enabled) {
                Some(resolved) if resolved.iter().any(|item| wildcard_match(value, item, false)) => {
                    return MatchResult::True;
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        return if unknown { MatchResult::Unknown } else { MatchResult::False };
    }
    if let Some(selectors) = negative {
        let mut unknown = false;
        for selector in selectors.values() {
            match resolve_resource_selector(selector, context, variables_enabled) {
                Some(resolved) if resolved.iter().any(|item| wildcard_match(value, item, false)) => {
                    return MatchResult::False;
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        return if unknown { MatchResult::Unknown } else { MatchResult::True };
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
                .any(|pattern| wildcard_match(actual, pattern, false)),
        ),
        "StringNotLike" | "ArnNotLike" => Some(
            expected
                .iter()
                .all(|pattern| !wildcard_match(actual, pattern, false)),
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
    context: &EvaluationContext,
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
            return MatchResult::Unknown;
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
                return MatchResult::Unknown;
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
    context: &EvaluationContext,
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

fn evaluate_scope<'a>(
    rows: impl Iterator<Item = &'a StatementRow>,
    action: &str,
    resource_arn: &str,
    context: &EvaluationContext,
    require_allow: bool,
) -> ScopeDecision {
    let mut has_allow = !require_allow;
    let mut has_definite_allow = !require_allow;
    let mut has_unresolved_deny = false;
    let mut has_unresolved_allow = false;

    for row in rows {
        let variables_enabled = row.policy_version.as_deref() == Some("2012-10-17");
        let statement = &row.statement;
        if selector_result(
            action,
            statement.action.as_ref(),
            statement.not_action.as_ref(),
            true,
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
        if resource == MatchResult::Unknown && condition != MatchResult::False {
            condition = MatchResult::Unknown;
        }
        if statement.effect.eq_ignore_ascii_case("deny") {
            if condition == MatchResult::True {
                return ScopeDecision {
                    allowed: false,
                    conditional: false,
                };
            }
            if condition == MatchResult::Unknown {
                has_unresolved_deny = true;
            }
        } else if statement.effect.eq_ignore_ascii_case("allow") {
            if condition == MatchResult::True {
                has_allow = true;
                has_definite_allow = true;
            } else if condition == MatchResult::Unknown {
                has_allow = true;
                has_unresolved_allow = true;
            }
        }
    }

    ScopeDecision {
        allowed: has_allow,
        conditional: has_unresolved_deny
            || (require_allow && !has_definite_allow && has_unresolved_allow),
    }
}

#[pyclass]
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
    ) -> PyResult<Vec<u8>> {
        let resources: Vec<ResourceProgram> = parse_programs(resource_programs)?;
        let length = principal_ids.len();
        if [
            actions.len(),
            resource_ids.len(),
            scp_program_ids.len(),
            rcp_program_ids.len(),
        ]
        .iter()
        .any(|item| *item != length)
        {
            return Err(PyValueError::new_err("request columns have different lengths"));
        }
        py.detach(|| {
            (0..length)
                .into_par_iter()
                .map(|index| {
                    self.evaluate_one(
                        &resources,
                        principal_ids[index],
                        &actions[index],
                        resource_ids[index],
                        scp_program_ids[index],
                        rcp_program_ids[index],
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        })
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
    ) -> Result<u8, PyErr> {
        let principal = self
            .principals
            .get(principal_id as usize)
            .ok_or_else(|| PyValueError::new_err("unknown principal ID"))?;
        let resource = resources
            .get(resource_id as usize)
            .ok_or_else(|| PyValueError::new_err("unknown resource ID"))?;
        let mut context = principal.context.clone();
        context.values.extend(resource.context.values.clone());
        context.resource_tags = resource.context.resource_tags.clone();
        context.resource_tags_known = resource.context.resource_tags_known;
        let mut conditional = false;

        for decision in [
            evaluate_scope(
                principal.identity.iter(),
                action,
                &resource.arn,
                &context,
                true,
            ),
            evaluate_scope(
                principal.boundary.iter(),
                action,
                &resource.arn,
                &context,
                principal.has_boundary,
            ),
        ] {
            if !decision.allowed {
                return Ok(DENIED);
            }
            conditional |= decision.conditional;
        }

        if !principal.principal_arn.contains(":role/aws-service-role/") {
            for program_id in [scp_program_id, rcp_program_id] {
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
                            .filter(|row| row.evaluation_scope == scope.as_str()),
                        action,
                        &resource.arn,
                        &context,
                        true,
                    );
                    if !decision.allowed {
                        return Ok(DENIED);
                    }
                    conditional |= decision.conditional;
                }
            }
        }

        let state = if conditional { CONDITIONAL } else { ALLOWED };
        let _resource_policy_count = resource.resource_policies.len();
        Ok(state)
    }
}

#[pymodule]
fn native_policy_evaluator(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeEvaluator>()?;
    module.add("DENIED", DENIED)?;
    module.add("ALLOWED", ALLOWED)?;
    module.add("CONDITIONAL", CONDITIONAL)?;
    module.add("NO_PROGRAM", NO_PROGRAM)?;
    Ok(())
}
