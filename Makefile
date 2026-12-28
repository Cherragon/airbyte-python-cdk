POETRY ?= poetry
TESTS ?= unit_tests
PYTHON_FILES ?= airbyte_cdk unit_tests
TYPED_FILES ?= airbyte_cdk

.PHONY: test lint format format-check type-check build

test:
	$(POETRY) run pytest $(TESTS)

lint:
	$(POETRY) run ruff check $(PYTHON_FILES)

format:
	$(POETRY) run ruff format $(PYTHON_FILES)

format-check:
	$(POETRY) run ruff format --check $(PYTHON_FILES)

type-check:
	$(POETRY) run mypy $(TYPED_FILES)

build:
	$(POETRY) build
