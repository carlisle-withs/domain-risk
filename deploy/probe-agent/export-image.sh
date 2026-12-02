#!/usr/bin/env sh
set -eu

IMAGE_TAG="${1:-netprobe/probe-agent:latest}"
OUTPUT_FILE="${2:-probe-agent-image.tar}"

docker build -f probe-agent/Dockerfile -t "${IMAGE_TAG}" .
docker save -o "${OUTPUT_FILE}" "${IMAGE_TAG}"
echo "saved ${IMAGE_TAG} to ${OUTPUT_FILE}"
