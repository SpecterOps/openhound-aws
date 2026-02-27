import ibis
import ibis.expr.types as ir
from ibis.expr.types import Table


def create_resources_with_identities(con: ibis.BaseBackend) -> Table:
    """Create unified table from all AWS resources

    Args:
        con (ibis.BaseBackend): The base Ibis backend (DuckDB)

    Returns:
        Table: Unified table of all AWS resources
    """

    resources = con.table("resources")
    groups = con.table("groups")
    users = con.table("users")
    roles = con.table("roles")
    policies = con.table("policies")

    # Union groups
    groups_union = groups.select(
        arn=groups.arn,
        account_id=groups.account_id.name("owning_account_id"),
        region=ibis.literal("global"),
        resource_type=ibis.literal("iam:group"),
        service=ibis.literal("iam"),
        properties=ibis.literal("{}"),
        last_reported_at=groups.create_date,
        name=groups.group_name,
        _dlt_id=groups._dlt_id,
        _dlt_load_id=groups._dlt_load_id,
    )

    # Union users
    users_union = users.select(
        arn=users.arn,
        account_id=users.account_id.name("owning_account_id"),
        region=ibis.literal("global"),
        resource_type=ibis.literal("iam:user"),
        service=ibis.literal("iam"),
        properties=ibis.literal("{}"),
        last_reported_at=users.create_date,
        name=users.user_name,
        _dlt_id=users._dlt_id,
        _dlt_load_id=users._dlt_load_id,
    )

    # Union roles
    roles_union = roles.select(
        arn=roles.arn,
        account_id=roles.account_id.name("owning_account_id"),
        region=ibis.literal("global"),
        resource_type=ibis.literal("iam:role"),
        service=ibis.literal("iam"),
        properties=ibis.literal("{}"),
        last_reported_at=roles.create_date,
        name=roles.role_name,
        _dlt_id=roles._dlt_id,
        _dlt_load_id=roles._dlt_load_id,
    )

    # Union policies
    policies_union = policies.select(
        arn=policies.arn,
        account_id=policies.account_id.name("owning_account_id"),
        region=ibis.literal("global"),
        resource_type=ibis.literal("iam:policy"),
        service=ibis.literal("iam"),
        properties=ibis.literal("{}"),
        last_reported_at=policies.create_date,
        name=policies.policy_name,
        _dlt_id=policies._dlt_id,
        _dlt_load_id=policies._dlt_load_id,
    )

    # Combine all
    return ibis.union(resources, groups_union, users_union, roles_union, policies_union)


def create_role_trust_statements(con: ibis.BaseBackend) -> Table:
    """Extract assume role trust policy statements from roles.

    Args:
        con (ibis.BaseBackend): The base Ibis backend (DuckDB)

    Returns:
        Table: Extracted assume role trust policy statements
    """

    roles = con.table("roles")

    # Unnest the assume_role_policy_document statements
    result = con.execute(
        """
        SELECT
            r.arn,
            r.role_name,
            r.role_id,
            r.account_id,
            CAST(stmt.key AS INTEGER) AS statement_index,
            json_extract_string(stmt.value, '$.Effect') as effect,
            json_extract_string(stmt.value, '$.Action') as action,
            json_extract(stmt.value, '$.Condition') as condition,
            json_extract(stmt.value, '$.Principal') as principal
        FROM roles r,
             json_each(r.assume_role_policy_document, '$.Statement') AS stmt
        """
    )

    return result


def create_used_policies(con: ibis.BaseBackend) -> Table:
    """Extract distinct used policies from policy attachments.

    Args:
        con (ibis.BaseBackend): The base Ibis backend (DuckDB)

    Returns:
        Table: Distinct used policies
    """

    policy_attachments = con.table("policy_attachments")

    return policy_attachments.select("policy_arn").distinct()


def transforms(con: ibis.BaseBackend) -> None:
    """Apply all AWS preprocessing transformations to DuckDB.

    resources_with_identities: Union of all resources, users, groups, roles, policies
    role_trust_statements: Extracted assume role trust policy statements
    used_policies: Distinct attached policies

    Args:
        con (ibis.BaseBackend): The base Ibis backend (DuckDB)
    """

    # Create resources_with_identities table
    resources_with_identities = create_resources_with_identities(con)
    con.create_table(
        "resources_with_identities", resources_with_identities, overwrite=True
    )

    # Create role_trust_statements table
    role_trust_statements = create_role_trust_statements(con)
    con.create_table("role_trust_statements", role_trust_statements, overwrite=True)

    # Create used_policies table
    used_policies = create_used_policies(con)
    con.create_table("used_policies", used_policies, overwrite=True)
