import json
from pathlib import Path


def test_composite_view_is_defined_only_for_eligible_composite_kinds() -> None:
    schema = json.loads(
        (Path(__file__).resolve().parents[1] / "extension/schema.json").read_text()
    )
    # Composition is independent of traversal. SSM reads omit the panel even
    # when a customer-key read composes SSM and KMS permissions.
    expected = {
        "AWS_CanUpdateSelfPolicy",
        "AWS_CanUpdateOtherPolicy",
        "AWS_CanUpdateAssumeRolePolicyAndAssume",
        "AWS_CanCreateAndAssumeAdminRole",
        "AWS_CanCreateAndAccessAdminUser",
        "AWS_CanCreateAndPassAdminRole",
        "AWS_CanCreateOIDCProviderAndAssumeRole",
        "AWS_CanCreateSAMLProviderAndAssumeRole",
        "AWS_CanPassRoleToService",
        "AWS_CanCreateAndAssociateEKSAccessEntry",
        "AWS_S3BucketAll",
        "AWS_LambdaFunctionWrite",
        "AWS_LambdaFunctionAll",
        "AWS_EC2CanVolumeSwap",
        "AWS_CanExecuteCloudFormationChangeSet",
    }
    panels = {
        edge["name"]: panel
        for edge in schema["relationship_kinds"]
        for key, panel in edge.get("info", {}).items()
        if key == "composite_view" or panel.get("title") == "Composite View"
    }
    assert set(panels) == expected
    for name, panel in panels.items():
        assert panel["title"] == "Composite View", name
        assert panel["markdown"]["content"].strip(), name
