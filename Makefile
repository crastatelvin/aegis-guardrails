.PHONY: install dev-backend dev-frontend test eval build-ui lint

install:
	uv sync
	cd frontend && npm install

dev-backend:
	AEGIS_ENV=development uv run uvicorn aegis.gateway.app:app --app-dir backend --host 127.0.0.1 --port 8000

dev-frontend:
	cd frontend && npm run dev

test:
	uv run pytest -q

lint:
	uv run ruff check backend tests
	cd frontend && npm run build

eval:
	uv run aegis eval run --suite all

build-ui:
	cd frontend && npm run build
