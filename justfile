set dotenv-load := true

collect +args='aws /tmp/output/raw/ --progress=log':
    @echo "Collecting data"
    uv run src/main.py collect {{args}}

preprocess +args='aws /tmp/output/raw/aws --progress=log': build-native
    @echo "Preprocessing data"
    uv run openhound preprocess {{args}}

build-native:
    @echo "Building native policy evaluator"
    uv run --with maturin maturin develop

convert +args='aws /tmp/output/raw/aws /tmp/output/graph/aws --progress=log': build-native
    @echo "Converting data"
    uv run openhound convert {{args}}

sync:
    @echo "Syncing dependencies"
    uv sync --group dev

lint:
    @echo "Checking code style"
    ruff check .

typecheck:
    @echo "Running type checks"
    uv run mypy src
