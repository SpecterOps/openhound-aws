"""Resolve a GHCR manifest without treating registry failures as missing images.

Print the digest on success; exit 3 only for a confirmed missing manifest or
repository. All authentication, protocol and transport failures exit 1.
"""

import base64
import hashlib
import json
import os
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def manifest_digest(image: str, reference: str) -> str | None:
    if not image.startswith("ghcr.io/"):
        raise ValueError("Expected a ghcr.io image")
    repository = image.removeprefix("ghcr.io/")
    credentials = base64.b64encode(
        f"{os.environ['GITHUB_ACTOR']}:{os.environ['GH_TOKEN']}".encode()
    ).decode()
    query = urlencode(
        {"service": "ghcr.io", "scope": f"repository:{repository}:pull,push"}
    )
    request = Request(
        f"https://ghcr.io/token?{query}",
        headers={"Authorization": f"Basic {credentials}"},
    )
    with urlopen(request, timeout=60) as response:
        token = json.load(response)["token"]
    request = Request(
        f"https://ghcr.io/v2/{repository}/manifests/{reference}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": (
                "application/vnd.oci.image.index.v1+json, "
                "application/vnd.docker.distribution.manifest.list.v2+json, "
                "application/vnd.oci.image.manifest.v1+json, "
                "application/vnd.docker.distribution.manifest.v2+json"
            ),
        },
    )
    try:
        with urlopen(request, timeout=60) as response:
            digest = "sha256:" + hashlib.sha256(response.read()).hexdigest()
            if response.headers.get("Docker-Content-Digest") != digest:
                raise ValueError("Registry returned an invalid manifest digest")
            return digest
    except HTTPError as error:
        if error.code == 404:
            codes = {item["code"] for item in json.load(error)["errors"]}
            if codes and codes <= {"MANIFEST_UNKNOWN", "NAME_UNKNOWN"}:
                return None
        raise


if __name__ == "__main__":
    try:
        result = manifest_digest(*sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError):
        # Avoid printing token responses or credential-bearing exceptions.
        sys.exit("GHCR manifest lookup failed; check registry access and connectivity")
    if result is None:
        sys.exit(3)
    print(result)
