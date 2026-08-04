# /// script
# requires-python = ">=3.14"
# dependencies = [
#     "duckdb==1.5.4",
#     "marimo>=0.23.11",
#     "pandas==3.0.3",
#     "polars[pyarrow]==1.40.1",
#     "sqlglot==30.8.0",
#     "pydantic"
# ]
# ///

import marimo

__generated_with = "0.23.15"
app = marimo.App(width="medium")


@app.cell
def _():
    import re
    from enum import StrEnum
    from typing import Annotated, Literal, Union

    import duckdb
    import marimo as mo
    import sqlglot
    from pydantic import BaseModel, Field, field_validator, model_validator

    return (mo,)


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        attach 'lookup.duckdb' (READ_ONLY)
        """
    )
    return


@app.cell
def _():
    BUCKET_EXAMPLE = 'arn:aws:s3:::og-inttest-openhoundrawr124454-eval-b-prn-notprincipal-deny'
    return


@app.cell
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.final_permission_triples where action = 'kms:Decrypt';
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.policy_statements where effect = 'Allow' and statement_id like '%411474712976%'
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.principal_policies;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.principal_policies where principal_arn = 'arn:aws:iam::411474712976:role/inttest-LambdaExecRole'
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.statement_permission_triples;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.statement_permission_triples where principal_arn = 'arn:aws:iam::411474712976:role/inttest-LambdaExecRole' and resource_arn = 'arn:aws:s3:::og-inttest-openhoundrawr124454-bucket-secret';
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.s3_account_public_access_blocks;
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.s3_permission_candidates
        """
    )
    return


@app.cell(hide_code=True)
def _(mo):
    _df = mo.sql(
        f"""
        select * from lookup.aws.s3_buckets where arn = 'arn:aws:s3:::og-inttest-openhoundrawr124454-bucket-secret'
        """
    )
    return


@app.cell
def _():
    return


if __name__ == "__main__":
    app.run()
