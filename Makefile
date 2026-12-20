.PHONY: build test up down smoke privacy-check contract regtest verify

build:
	go build -o bin/ ./cmd/...

test:
	go test ./...

up:
	docker compose up -d --build

down:
	docker compose down -v

smoke: build up
	bash scripts/smoke.sh

privacy-check:
	bash scripts/privacy-check.sh "$$(cat .last_txid)"

contract:
	go test ./internal/zcash/... -run Contract -v

regtest:
	docker compose --profile regtest up -d && bash scripts/regtest-up.sh

verify:
	bash scripts/verify-commit.sh
