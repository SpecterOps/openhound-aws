set dotenv-load := true

collect +args:
    @echo "Collecting data"
    uv run src/main.py collect {{args}}

convert +args:
    @echo "Converting data"
    uv run openhound convert {{args}}

lock:
    @echo "Locking dependencies"
    uv lock

service:
    @echo "Starting openhound as a service"
    uv run openhound service start

bump +args:
    uv version --bump {{args}}

sync:
    @echo "Syncing dependencies"
    uv sync --group dev

lint:
    @echo "Checking code style"
    ruff check .

typecheck:
    @echo "Running type checks"
    uv run mypy openhound

build:
    @echo "Building the package"
    uv build

publish +args: (build)
    @echo "Publishing package"
    uv publish {{args}}


docs:
    @echo "Starting documentation server"
    mkdocs serve
