#!/bin/bash
set -euo pipefail

echo "=== 1. Checking git status ==="
status=$(git status --porcelain)
if [ -n "$status" ]; then
  echo "Uncommitted changes detected:"
  echo "$status"
  echo "Note: Before final submission, commit and push all changes."
fi

echo "=== 2. Current HEAD Commit ==="
COMMIT=$(git rev-parse HEAD 2>/dev/null || echo "not-a-git-commit")
echo "Commit: $COMMIT"

echo "=== 3. Running unit & e2e test suite ==="
go test ./...

echo "=== Verification script complete ==="
