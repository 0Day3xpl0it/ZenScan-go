#!/bin/sh
# Build zenscan-go for every supported platform into the folder given, with checksums.
set -eu
out=${1:-dist}
mkdir -p "$out"
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name="zenscan-go-$os-$arch"
	[ "$os" = windows ] && name="$name.exe"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$out/$name" ./cmd/zenscan-go
	echo "built $name"
done
(cd "$out" && sha256sum zenscan-go-* >SHA256SUMS)
