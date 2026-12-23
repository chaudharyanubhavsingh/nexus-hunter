# Nexus Hunter - development helpers

.PHONY: help install backend frontend lab clean

help:
	@echo "Nexus Hunter"
	@echo ""
	@echo "  make install    install backend and frontend dependencies"
	@echo "  make backend    run the scanner API on http://127.0.0.1:8000"
	@echo "  make frontend   run the dashboard on http://localhost:3000"
	@echo "  make lab        run the bundled vulnerable app on http://localhost:3002"
	@echo "  make clean      remove local databases, caches and build output"

install:
	python -m pip install -r backend/requirements.txt
	cd frontend && npm install

backend:
	cd backend && uvicorn main:app --host 127.0.0.1 --port 8000 --reload

frontend:
	cd frontend && npm run dev

lab:
	cd enterprise-vuln-app/backend && npm install && npm run dev

clean:
	rm -rf backend/nexus_hunter.db backend/nexus_hunter.db-wal backend/nexus_hunter.db-shm
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	rm -rf frontend/dist
