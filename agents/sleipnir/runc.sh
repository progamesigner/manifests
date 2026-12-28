#!/bin/sh
# runc shim for dockerd in a user-namespaced pod: cgroups are not delegated, so run without them
bundle=.
prev=
for arg in "$@"; do
  case $prev in -b|--bundle) bundle=$arg ;; esac
  case $arg in --bundle=*) bundle=${arg#--bundle=} ;; esac
  prev=$arg
done
if [ -f "$bundle/config.json" ]; then
  sed -i 's/"cgroupsPath":"[^"]*",\{0,1\}//' "$bundle/config.json"
fi
exec /usr/local/bin/runc --rootless=true "$@"
