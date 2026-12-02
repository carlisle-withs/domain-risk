#!/usr/bin/env sh
set -eu

IMAGE_TAG="${1:-netprobe/probe-agent:latest}"
docker build -f probe-agent/Dockerfile -t "${IMAGE_TAG}" .
echo "built ${IMAGE_TAG}"

