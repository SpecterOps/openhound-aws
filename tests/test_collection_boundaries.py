"""Collection failures are isolated; cancellation remains control flow."""

import logging
from concurrent.futures import CancelledError, Future
from types import SimpleNamespace

import dlt
import pytest

from openhound_aws.asset import AWSOpenHound
from openhound_aws.collection_errors import CollectionFailures
from openhound_aws.models import AWSRegion
from openhound_aws.resources.common import safe_defer


@pytest.mark.parametrize('failure', [RuntimeError, ValueError, OSError])
def test_deferred_ordinary_failure_continues(failure, caplog):
    @safe_defer
    def read():
        raise failure('synthetic-secret')

    with caplog.at_level(logging.INFO):
        assert read()() is None
    assert failure.__name__ in caplog.text
    assert 'synthetic-secret' not in caplog.text


@pytest.mark.parametrize('failure', [CancelledError, KeyboardInterrupt, SystemExit])
def test_deferred_control_flow_propagates(failure):
    @safe_defer
    def read():
        raise failure()

    with pytest.raises(failure):
        read()()


def test_future_failure_preserves_records_and_later_scopes(caplog):
    app = AWSOpenHound('future_fault')

    class Auth(dict):
        failures = CollectionFailures()

    auth = Auth()

    @app.transformer(name='future_faults')
    def read(region, auth):
        yield {'id': f'{region.account_id}/{region.region_name}/before'}
        future = Future()
        future.set_exception(RuntimeError('synthetic-secret'))
        yield future.result
        yield {'id': f'{region.account_id}/{region.region_name}/after'}

    scopes = [(a, r) for a in ('111111111111', '222222222222')
              for r in ('us-east-1', 'eu-west-1')]
    regions = dlt.resource([AWSRegion(AccountId=a, RegionName=r) for a, r in scopes])
    with caplog.at_level(logging.INFO):
        rows = list(regions | read(auth))
        auth.failures.log_summary()
    assert {row['id'] for row in rows} == {
        f'{a}/{r}/{suffix}' for a, r in scopes for suffix in ('before', 'after')}
    assert caplog.text.count('count=1') == 4
    assert 'synthetic-secret' not in caplog.text


def test_bad_model_does_not_discard_later_items(caplog):
    from pydantic import BaseModel, field_validator

    class Row(BaseModel):
        id: int

        @field_validator('id')
        @classmethod
        def check_id(cls, value):
            if value == 2:
                raise RuntimeError('synthetic-secret')
            return value

    app = AWSOpenHound('model_fault')

    @app.resource(columns=Row)
    def records():
        yield {'id': 1}
        yield {'id': 2}
        yield {'id': 3}

    with caplog.at_level(logging.INFO):
        rows = list(records)
    assert [row.id if hasattr(row, 'id') else row['id'] for row in rows] == [1, 3]
    assert 'RuntimeError' in caplog.text
    assert 'synthetic-secret' not in caplog.text
