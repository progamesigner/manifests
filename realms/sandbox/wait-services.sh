#!/bin/bash
# Waits until the named test services answer, or all of them. Usage: wait-services [name...]
# RUN_SERVICES lists them as name:port:check, where check is tcp, redis or http:/path.
set -u

timeout=300

answers() {
  local port=$1
  local check=$2
  case $check in
    http:*)
      curl --fail --silent --max-time 2 --output /dev/null "http://127.0.0.1:$port${check#http:}"
      ;;
    redis)
      (
        exec 3<>"/dev/tcp/127.0.0.1/$port"
        printf 'PING\r\n' >&3
        read -r -t 2 reply <&3
        [[ $reply == +PONG* ]]
      ) 2>/dev/null
      ;;
    *)
      (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null
      ;;
  esac
}

for service in ${RUN_SERVICES:-}; do
  IFS=: read -r name port check <<< "$service"
  if [ $# -gt 0 ] && [[ " $* " != *" $name "* ]]; then
    continue
  fi
  until answers "$port" "$check"; do
    if [ "$SECONDS" -ge "$timeout" ]; then
      echo "wait-services: $name did not answer within $timeout seconds" >&2
      exit 1
    fi
    sleep 0.2
  done
done
