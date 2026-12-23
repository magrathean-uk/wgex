#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Compares Engine/go/vendor with the modules go.mod and go.sum name, downloaded afresh into a temporary folder. The builds use
# -mod=vendor, which reads vendor/modules.txt only, so an edited vendored file would otherwise go unnoticed. Needs the network;
# part of the pin-bump checklist (Engine/README.md) and of `just release mac green`, not of `just check`.
set -euo pipefail
engine="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../Engine/go" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/wgex-go-vendor.XXXXXX")"
# No exit handler: a failure leaves the folder for a look at the difference. It is under TMPDIR.
mkdir "$work/go"
(cd "$engine" && tar -cf - --exclude ./vendor .) | tar -xf - -C "$work/go"
cd "$work/go"
# go.sum decides which bytes are right; the public proxy only supplies them, whatever the caller's shell says about proxies.
export GOWORK=off GOFLAGS='' GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org,direct GONOSUMDB='' GOPRIVATE='' GOINSECURE=''
go mod vendor
go mod verify
status=0
for name in go.mod go.sum; do
  diff -u "$engine/$name" "$name" || status=1
done
diff -r -x .DS_Store "$engine/vendor" vendor || status=1
if ((status)); then
  echo "check-go-vendor: FAIL (Engine/go/vendor is not what go.mod and go.sum name; fresh copy: $work/go/vendor)" >&2
  exit 1
fi
rm -rf "$work"
echo 'check-go-vendor: ok (Engine/go/vendor matches go.sum)'
