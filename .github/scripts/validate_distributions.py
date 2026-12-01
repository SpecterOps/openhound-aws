"""Validate exactly the Python artifacts that the release job will upload."""

import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path


def validate(directory: Path, version: str) -> None:
    (wheel,) = directory.glob("*.whl")
    (sdist,) = directory.glob("*.tar.gz")
    if set(directory.iterdir()) != {wheel, sdist}:
        raise ValueError("Expected exactly one wheel and one sdist")
    if (
        not wheel.name.endswith("_x86_64.whl")
        or "-cp313-cp313-manylinux_" not in wheel.name
    ):
        raise ValueError("Expected a manylinux x86_64 CPython 3.13 wheel")

    # Check every Python module, SQL transform and data asset against the tag's
    # source tree, rather than checking just a representative file.
    sources = {
        str(path.relative_to("src")): path.read_bytes()
        for path in Path("src/openhound_aws").rglob("*")
        if path.is_file() and path.suffix in {".py", ".sql", ".json", ".jsonl"}
    }
    sources["extension.yaml"] = Path("extension.yaml").read_bytes()
    with zipfile.ZipFile(wheel) as archive:
        (metadata,) = (
            n for n in archive.namelist() if n.endswith(".dist-info/METADATA")
        )
        check_metadata(archive.read(metadata), version)
        if not any(
            n.startswith("openhound_aws/native_policy_evaluator.") and n.endswith(".so")
            for n in archive.namelist()
        ):
            raise ValueError("Wheel has no native evaluator")
        for name, content in sources.items():
            if archive.read(name) != content:
                raise ValueError(f"Wheel asset differs from source: {name}")

    with tarfile.open(sdist) as source_archive:
        (metadata,) = (
            n
            for n in source_archive.getnames()
            if n.count("/") == 1 and n.endswith("/PKG-INFO")
        )
        prefix = metadata.removesuffix("PKG-INFO")

        def read(name: str) -> bytes:
            stream = source_archive.extractfile(prefix + name)
            if stream is None:
                raise ValueError(f"Missing sdist file: {name}")
            return stream.read()

        check_metadata(read("PKG-INFO"), version)
        for name, content in sources.items():
            sdist_name = name if name == "extension.yaml" else "src/" + name
            if read(sdist_name) != content:
                raise ValueError(f"Sdist asset differs from source: {name}")
        # Maturin may normalize Cargo.toml (for example adding readme).
        if tomllib.loads(read("Cargo.toml").decode())["package"]["version"] != version:
            raise ValueError("Sdist Cargo version differs from the release")
        for path in [
            Path("Cargo.lock"),
            Path("pyproject.toml"),
            *Path("native").rglob("*.rs"),
        ]:
            if read(str(path)) != path.read_bytes():
                raise ValueError(f"Sdist build source differs: {path}")


def check_metadata(content: bytes, version: str) -> None:
    metadata = BytesParser().parsebytes(content)
    if metadata["Name"] != "openhound-aws" or metadata["Version"] != version:
        raise ValueError("Distribution name/version differs from the validated release")


if __name__ == "__main__":
    validate(Path(sys.argv[1]), sys.argv[2])
    print("Validated wheel and sdist versions, native module and collector assets")
