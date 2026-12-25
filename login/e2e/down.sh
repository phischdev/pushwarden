#!/usr/bin/env bash
# By label, so it also clears a setup whose files have changed since
docker compose -p wl down -v --remove-orphans 2>&1 | tail -1
