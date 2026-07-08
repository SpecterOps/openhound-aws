import os


os.environ.setdefault("RUNTIME__LOG_PATH", "/tmp/openhound-test-logs")


def test_models_package_imports() -> None:
    import openhound_aws.models as models

    assert models.Account is not None
    assert models.EKSNodeGroup is not None
