"""Thin BloodHound CE upload client. Replaces bhopengraph.BloodHoundClient.

Only implements the surface AWSHound actually uses from the CLI's
``_upload_to_bloodhound`` path:

* ``BloodHoundClient(base_url, token_id, token_key)``
* ``upload_graph_from_file(path) -> int`` — runs the 3-step file-upload protocol
* ``upload_icons_from_file(path) -> list`` — upserts custom-node icon configs

The HMAC-SHA256 signing chain is identical to bhopengraph's so an existing
BloodHound deployment that accepts bhopengraph-signed requests accepts these
too. Uses ``urllib`` only — no ``requests`` dependency.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import zipfile
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class BloodHoundAPIError(Exception):
    """Raised when a BloodHound API request returns a non-2xx response."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        response_body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class BloodHoundClient:
    """Authenticated client for the BloodHound CE ingest + admin API.

    Authentication uses BloodHound's chained-HMAC scheme:

      1. HMAC-SHA256(token_key,           method + path)         → operation_digest
      2. HMAC-SHA256(operation_digest,    iso_datetime[:13])     → date_digest
      3. HMAC-SHA256(date_digest,         body or empty)         → signature

    The base64-encoded signature plus ``RequestDate`` and the token-id-bearing
    ``Authorization: bhesignature <id>`` header travel with every request.
    Don't change the order or the date-prefix length — BloodHound's server
    repeats the same computation and a mismatch returns 401 with no useful
    detail.
    """

    def __init__(self, base_url: str, token_id: str, token_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_id = token_id
        self.token_key = token_key

    # ----- HTTP plumbing ----- #

    def _sign_request(
        self, method: str, uri: str, body: bytes | None = None
    ) -> dict[str, str]:
        now = datetime.now(UTC)
        request_date = now.isoformat(timespec="seconds").replace("+00:00", "Z")

        digester = hmac.new(self.token_key.encode("utf-8"), digestmod=hashlib.sha256)
        digester.update((method.upper() + uri).encode("utf-8"))

        digester = hmac.new(digester.digest(), digestmod=hashlib.sha256)
        # Date prefix truncated to "YYYY-MM-DDTHH" (13 chars) — server expects
        # exactly that window so signatures stay valid for ~1 hour without
        # being replayable forever.
        digester.update(request_date[:13].encode("utf-8"))

        digester = hmac.new(digester.digest(), digestmod=hashlib.sha256)
        if body is not None:
            digester.update(body)

        signature = base64.b64encode(digester.digest()).decode("utf-8")

        return {
            "Authorization": f"bhesignature {self.token_id}",
            "RequestDate": request_date,
            "Signature": signature,
        }

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        uri = path if path.startswith("/") else f"/{path}"
        url = self.base_url + uri

        body_bytes: bytes | None = None
        if body is not None:
            body_bytes = json.dumps(body).encode("utf-8")

        headers = self._sign_request(method, uri, body_bytes)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)

        req = Request(url, data=body_bytes, headers=headers, method=method.upper())

        try:
            with urlopen(req) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except HTTPError as e:
            error_body = ""
            try:
                error_body = e.read().decode("utf-8")
            except Exception:
                pass
            raise BloodHoundAPIError(
                f"{method} {uri} returned HTTP {e.code}",
                status_code=e.code,
                response_body=error_body,
            ) from e
        except URLError as e:
            raise BloodHoundAPIError(f"{method} {uri} network error: {e.reason}") from e

    # ----- Graph upload ----- #

    def upload_graph(
        self, graph_data: dict[str, Any], file_name: str = "opengraph-ingest.json"
    ) -> int:
        """Run the 3-step file-upload protocol and return the ingest job id.

        Steps:
          1. POST /api/v2/file-upload/start            — opens a job, returns id
          2. POST /api/v2/file-upload/{id}             — sends the JSON payload
          3. POST /api/v2/file-upload/{id}/end         — finalises the job

        Step 3 always runs even if step 2 raises, so a partial upload doesn't
        leave a half-open job server-side. The original error from step 2
        propagates; an error from step 3 only propagates when step 2 succeeded.
        """
        start_response = self._request("POST", "/api/v2/file-upload/start")
        try:
            job_id = int(start_response.get("data", {}).get("id", 0))
        except (TypeError, ValueError):
            job_id = 0
        if not job_id:
            raise ValueError("BloodHound returned an invalid ingest job ID.")

        upload_error: Exception | None = None
        try:
            self._request(
                "POST",
                f"/api/v2/file-upload/{job_id}",
                body=graph_data,
                extra_headers={"X-File-Upload-Name": file_name},
            )
        except Exception as e:
            upload_error = e
            raise
        finally:
            try:
                self._request("POST", f"/api/v2/file-upload/{job_id}/end")
            except Exception as end_error:
                # Only surface a finalise failure if the upload itself
                # succeeded — otherwise the upload error is the real cause.
                if upload_error is None:
                    raise end_error

        return job_id

    def upload_graph_from_file(self, filepath: str, file_name: str | None = None) -> int:
        # Transparently read the streamed-zip / gzip output that the exporter
        # writes by default, as well as plain JSON. (The graph is still loaded
        # whole here for the JSON upload API — streaming upload is a separate
        # concern; this just decompresses on read.)
        lower = filepath.lower()
        if lower.endswith(".zip"):
            with zipfile.ZipFile(filepath) as zf:
                entry = next(n for n in zf.namelist() if n.endswith(".json")) \
                    if any(n.endswith(".json") for n in zf.namelist()) else zf.namelist()[0]
                graph_data = json.loads(zf.read(entry).decode("utf-8"))
        elif lower.endswith(".gz"):
            with gzip.open(filepath, "rt", encoding="utf-8") as f:
                graph_data = json.load(f)
        else:
            with open(filepath) as f:
                graph_data = json.load(f)
        if file_name is None:
            # Strip the compression suffix so the upload is named like the JSON.
            base = os.path.basename(filepath)
            if base.lower().endswith((".zip", ".gz")):
                base = base.rsplit(".", 1)[0]
            file_name = base
        return self.upload_graph(graph_data, file_name=file_name)

    # ----- Icon management ----- #

    def upload_icons(self, icons_config: dict[str, Any]) -> list[dict[str, Any]]:
        """Upsert custom-node icon configs. PUT-first, POST on 404.

        Accepts the API-aligned shape:
            {"custom_nodes": [{"kindName": "...", "config": {"icon": {...}}}]}
        """
        results: list[dict[str, Any]] = []
        for entry in icons_config.get("custom_nodes", []):
            kind_name = entry["kindName"]
            icon_config = entry["config"]["icon"]
            try:
                result = self._update_custom_node(kind_name, icon_config)
                results.append({"kind": kind_name, "action": "updated", "result": result})
            except BloodHoundAPIError as e:
                if e.status_code == 404:
                    result = self._create_custom_node(kind_name, icon_config)
                    results.append(
                        {"kind": kind_name, "action": "created", "result": result}
                    )
                else:
                    raise
        return results

    def upload_icons_from_file(self, filepath: str) -> list[dict[str, Any]]:
        with open(filepath) as f:
            icons_config = json.load(f)
        return self.upload_icons(icons_config)

    def _update_custom_node(
        self, kind_name: str, icon_config: dict[str, Any]
    ) -> dict[str, Any]:
        return self._request(
            "PUT",
            f"/api/v2/custom-nodes/{kind_name}",
            body={"config": {"icon": icon_config}},
        )

    def _create_custom_node(
        self, kind_name: str, icon_config: dict[str, Any]
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/v2/custom-nodes",
            body={
                "custom_types": {
                    kind_name: {"icon": icon_config},
                },
            },
        )

    def __repr__(self) -> str:
        return f"BloodHoundClient(base_url='{self.base_url}', token_id='{self.token_id}')"
