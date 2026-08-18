-- Small state records required by account-owned resource permission evaluators.
-- Conversion reads these rows directly by account; all cross-resource matching
-- remains in preprocessing.
SET VARIABLE conversion_ssm_managed_input_query = (
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = '__SCHEMA__'
              AND table_name = 'ssm_managed_instances'
        ) THEN 'SELECT account_id, region, instance_information '
             || 'FROM __SCHEMA__.ssm_managed_instances'
        ELSE 'SELECT NULL::VARCHAR AS account_id, '
             || 'NULL::VARCHAR AS region, '
             || 'NULL::JSON AS instance_information WHERE FALSE'
    END
);

CREATE OR REPLACE TABLE __SCHEMA__.conversion_resource_contexts AS
SELECT
    instances.account_id,
    instances.arn AS resource_arn,
    'ec2:instance'::VARCHAR AS resource_type,
    instances.region,
    instances.instance::VARCHAR AS resource_context,
    EXISTS (
        SELECT 1
        FROM query(getvariable('conversion_ssm_managed_input_query')) managed
        WHERE managed.account_id = instances.account_id
          AND managed.region = instances.region
          AND json_extract_string(
                managed.instance_information,
                '$.InstanceId'
              ) = json_extract_string(instances.instance, '$.InstanceId')
    ) AS state_flag
FROM __SCHEMA__.ec2_instances instances

UNION ALL

SELECT
    parameters.account_id,
    coalesce(
        json_extract_string(parameters.parameter, '$.ARN'),
        'arn:aws:ssm:' || parameters.region || ':' || parameters.account_id
            || ':parameter'
            || CASE
                WHEN starts_with(
                    json_extract_string(parameters.parameter, '$.Name'),
                    '/'
                ) THEN json_extract_string(parameters.parameter, '$.Name')
                ELSE '/' || json_extract_string(parameters.parameter, '$.Name')
               END
    ) AS resource_arn,
    'ssm:parameter'::VARCHAR AS resource_type,
    parameters.region,
    parameters.parameter::VARCHAR AS resource_context,
    FALSE AS state_flag
FROM __SCHEMA__.ssm_parameters parameters;
