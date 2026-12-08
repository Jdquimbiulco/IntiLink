#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

ACTION="${1:-}"

ensure_env_files() {
  if [[ ! -f auth-service/.env ]]; then
    cp auth-service/.env.example auth-service/.env
  fi
  if [[ ! -f stego-service/.env ]]; then
    cp stego-service/.env.example stego-service/.env
  fi

  if grep -q "change_me_service_token_between_auth_stego" auth-service/.env stego-service/.env; then
    EPHEMERAL_TOKEN="$(openssl rand -hex 32)"
    sed -i "s|^SERVICE_TOKEN=.*|SERVICE_TOKEN=${EPHEMERAL_TOKEN}|" auth-service/.env stego-service/.env
    unset EPHEMERAL_TOKEN
  fi
}

case "${ACTION}" in
  up)
    ensure_env_files
    docker compose up -d --build --wait
    docker compose ps
    ;;
  down)
    docker compose down -v --remove-orphans
    ;;
  status)
    docker compose ps
    ;;
  *)
    printf 'Uso: %s {up|down|status}\n' "$0" >&2
    exit 2
    ;;
esac
