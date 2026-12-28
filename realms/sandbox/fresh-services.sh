#!/bin/bash
# Restarts every test service empty, then runs a command. Usage: fresh-services command [args...]
# The supervisor of a service restarts it when "want" changes, then copies that number to "have".
set -u

timeout=120
folder=${RUN_SERVICES_DIR:-/run/services}

if [ $# -eq 0 ]; then
  echo "usage: fresh-services command [args...]" >&2
  exit 2
fi

if [ -z "${RUN_SERVICES:-}" ]; then
  exec "$@"
fi

# One command at a time: the lock is held until this one ends
exec 9>"$folder/lock"
flock 9

for service in $RUN_SERVICES; do
  control=$folder/${service%%:*}
  mkdir -p "$control"
  restarts=$(cat "$control/want" 2>/dev/null || echo 0)
  echo $((restarts + 1)) > "$control/want.tmp"
  mv "$control/want.tmp" "$control/want"
done

deadline=$((SECONDS + timeout))
for service in $RUN_SERVICES; do
  name=${service%%:*}
  until cmp --silent "$folder/$name/want" "$folder/$name/have"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "fresh-services: $name did not restart within $timeout seconds" >&2
      exit 1
    fi
    sleep 0.2
  done
done

wait-services || exit 1

# Without the lock, so that a process the command leaves behind cannot keep it
"$@" 9>&-
