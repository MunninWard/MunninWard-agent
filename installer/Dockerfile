# get-agent: the installer image the platform's install command runs on Linux hosts.
#
#   sudo docker run --rm --privileged --pid=host -v /:/host ghcr.io/munninward/get-agent \
#     install --org <org> --agent-id <agent> --gateway wss://agent.example.com --token <token>
#
# It copies the agent binary to the host and runs it in the host's namespaces, so the agent is
# installed as a native systemd service (not a container). Build from apps/munninWard-agent:
#
#   docker build -f installer/Dockerfile -t ghcr.io/munninward/get-agent:$(cat VERSION) \
#     --build-arg VERSION=$(cat VERSION) --build-arg RELEASE_KEY=<AGENT_RELEASE_PUBLIC_KEY> .

FROM golang:1.25-alpine AS build
ARG VERSION=0.0.0-dev
ARG RELEASE_KEY=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.releaseKey=${RELEASE_KEY}" \
      -o /out/muninnward-agent ./cmd/muninnward-agent

FROM alpine:3.22
RUN apk add --no-cache util-linux
COPY --from=build /out/muninnward-agent /opt/muninnward/muninnward-agent
COPY installer/entrypoint.sh /opt/muninnward/entrypoint.sh
RUN chmod 0755 /opt/muninnward/entrypoint.sh /opt/muninnward/muninnward-agent
ENTRYPOINT ["/opt/muninnward/entrypoint.sh"]
