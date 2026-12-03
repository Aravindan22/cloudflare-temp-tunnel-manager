.PHONY: run test fmt

run:
	uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload

test:
	pytest

fmt:
	python3 -m ruff format app tests || true
