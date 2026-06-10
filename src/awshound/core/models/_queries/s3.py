"""S3 bucket and object queries for AccountDataStore."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from awshound.core.models._queries import fetch_arns, stream_arns
from awshound.core.models.types import S3Data

if TYPE_CHECKING:
    from awshound.core.models.account_data import AccountDataStore
    from awshound.core.models.s3_filter import S3FilterConfig


def add_s3_data(
    store: AccountDataStore,
    s3_data: S3Data,
    s3_filter: S3FilterConfig | None = None,
) -> None:
    """Replace stored S3 buckets/objects/BPA for the account in ``s3_data['AccountId']``.

    When *s3_filter* is provided the payload is filtered first; the
    surviving subset is what gets persisted.
    """
    if s3_filter is not None:
        s3_data = s3_filter.filter_s3_data(s3_data)
    account_id = s3_data.get("AccountId", "")
    if not account_id:
        raise ValueError("S3 data missing required 'AccountId' field")
    with store._db_lock:
        store._con.execute(
            "DELETE FROM s3_object WHERE bucket_arn IN "
            "(SELECT arn FROM s3_bucket WHERE account_id = ?)",
            [account_id],
        )
        store._con.execute("DELETE FROM s3_bucket WHERE account_id = ?", [account_id])
        store._con.execute(
            "DELETE FROM account_public_access_block WHERE account_id = ?",
            [account_id],
        )
        store._store.ingest_s3(s3_data)


def get_s3_data(store: AccountDataStore, account_id: str) -> S3Data | None:
    """Return the S3Data blob for ``account_id``, or ``None`` if never ingested.

    Bucket-level fields and per-bucket objects are rehydrated from their
    DuckDB blob columns; the account-level BPA is joined in as the
    ``AccountPublicAccessBlock`` field.
    """
    marker = store._fetchone(
        "SELECT 1 FROM collection_status WHERE account_id = ? AND service = 's3' LIMIT 1",
        [account_id],
    )
    bucket_rows = store._fetchall(
        """
        SELECT arn, name, region, creation_date, policy_blob, acl_blob,
               bpa_blob, ownership_blob, tags_blob
        FROM s3_bucket WHERE account_id = ?
        """,
        [account_id],
    )
    if marker is None and not bucket_rows:
        return None

    buckets: list[dict[str, Any]] = []
    for (
        arn,
        name,
        region,
        creation_date,
        policy_blob,
        acl_blob,
        bpa_blob,
        ownership_blob,
        tags_blob,
    ) in bucket_rows:
        object_rows = store._fetchall(
            "SELECT blob FROM s3_object WHERE bucket_arn = ?",
            [arn],
        )
        objects = [
            obj
            for obj in (store._loads(blob) for (blob,) in object_rows)
            if isinstance(obj, dict)
        ]
        buckets.append(
            {
                "Name": name,
                "Arn": arn,
                "Region": region,
                "CreationDate": creation_date,
                "BucketPolicy": store._loads(policy_blob),
                "Acl": store._loads(acl_blob),
                "PublicAccessBlock": store._loads(bpa_blob),
                "OwnershipControls": store._loads(ownership_blob),
                "Tags": store._loads(tags_blob),
                "Objects": objects,
            }
        )
    bpa_row = store._fetchone(
        "SELECT bpa_blob FROM account_public_access_block WHERE account_id = ?",
        [account_id],
    )
    bpa = store._loads(bpa_row[0]) if bpa_row else None
    return S3Data(AccountId=account_id, Buckets=buckets, AccountPublicAccessBlock=bpa or {})


def get_s3_bucket_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return S3 bucket ARNs (optionally scoped to one account)."""
    return fetch_arns(store, "s3_bucket", account_id)


def iter_s3_bucket_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream S3 bucket ARNs (optionally scoped to one account)."""
    yield from stream_arns(store, "s3_bucket", account_id)


def get_s3_object_arns(
    store: AccountDataStore, account_id: str | None = None
) -> list[str]:
    """Return S3 object ARNs (``arn:aws:s3:::<bucket>/<key>``)."""
    if account_id is not None:
        rows = store._fetchall(
            """
            SELECT b.name, o.key
            FROM s3_object o
            JOIN s3_bucket b ON b.arn = o.bucket_arn
            WHERE b.account_id = ?
            """,
            [account_id],
        )
    else:
        rows = store._fetchall(
            """
            SELECT b.name, o.key
            FROM s3_object o
            JOIN s3_bucket b ON b.arn = o.bucket_arn
            """,
        )
    return [f"arn:aws:s3:::{bucket_name}/{key}" for bucket_name, key in rows]


def iter_s3_object_arns(
    store: AccountDataStore, account_id: str | None = None
) -> Iterator[str]:
    """Stream S3 object ARNs via a join, without materialising all of them."""
    if account_id is not None:
        sql = """
            SELECT b.name, o.key
            FROM s3_object o
            JOIN s3_bucket b ON b.arn = o.bucket_arn
            WHERE b.account_id = ?
        """
        params: list[Any] = [account_id]
    else:
        sql = """
            SELECT b.name, o.key
            FROM s3_object o
            JOIN s3_bucket b ON b.arn = o.bucket_arn
        """
        params = []
    for bucket_name, key in store._stream(sql, params):
        yield f"arn:aws:s3:::{bucket_name}/{key}"
