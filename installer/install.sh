#!/bin/sh
# MuninnWard monitoring agent installer for macOS (published with each release; the release
# pipeline fills in the version and the SHA-256 of each binary). Linux uses install-linux.sh.
#
# New agent (command shown when an agent is created in a project):
#   curl -fsSL <release>/install.sh | sudo MUNINNWARD_INSTALL_TOKEN='<token>' sh -s -- \
#     --agent-id <id> --gateway wss://agent.example.com --org <org>
#
# --mode dev (test installations only) also allows an unencrypted ws:// gateway.
#
# Existing agent ("Add existing agent", shows a pairing code):
#   curl -fsSL <release>/install.sh | sudo sh -s -- --pair --gateway wss://agent.example.com
#
# The token is read from MUNINNWARD_INSTALL_TOKEN so it does not appear in the process list; it
# works once and expires within an hour anyway.
set -eu

VERSION='__AGENT_VERSION__'
SHA256_AMD64='__SHA256_DARWIN_AMD64__'
SHA256_ARM64='__SHA256_DARWIN_ARM64__'
BASE_URL="${MUNINNWARD_RELEASE_URL:-https://github.com/MunninWard/MunninWard-agent/releases/download/agent-v$VERSION}"
BASE_URL="${BASE_URL%/}"
INSTALL_DIR=/usr/local/bin

fail() {
  echo "muninnward: $*" >&2
  exit 1
}

agent_id='' gateway='' org='' mode='prod' pair=0 removal_code=''
while [ $# -gt 0 ]; do
  case "$1" in
    --agent-id) agent_id="${2:-}"; shift 2 ;;
    --gateway) gateway="${2:-}"; shift 2 ;;
    --org) org="${2:-}"; shift 2 ;;
    --mode) mode="${2:-}"; shift 2 ;;
    --removal-code) removal_code="${2:-}"; shift 2 ;;
    --pair) pair=1; shift ;;
    *) fail "unknown option $1" ;;
  esac
done

[ "$(uname -s)" = Darwin ] || fail "this installer is for macOS; on Linux use install-linux.sh."
[ "$(id -u)" -eq 0 ] || fail "run it with sudo."
[ -n "$gateway" ] || fail "--gateway is required."
case "$mode" in prod | dev) ;; *) fail "--mode is prod or dev." ;; esac
if [ "$pair" -eq 0 ]; then
  [ -n "$agent_id" ] || fail "--agent-id is required (or use --pair for an existing agent)."
  [ -n "${MUNINNWARD_INSTALL_TOKEN:-}" ] || fail "set MUNINNWARD_INSTALL_TOKEN to the install token shown in MuninnWard."
fi

case "$(uname -m)" in
  arm64) arch=arm64; expected="$SHA256_ARM64" ;;
  x86_64) arch=amd64; expected="$SHA256_AMD64" ;;
  *) fail "unsupported architecture $(uname -m)." ;;
esac
case "$expected" in __*) fail "this installer has no release hash for darwin/$arch." ;; esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading MuninnWard agent $VERSION ($arch)..."
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/muninnward-agent" "$BASE_URL/muninnward-agent-darwin-$arch" ||
  fail "download failed."
actual="$(shasum -a 256 "$tmp/muninnward-agent" | awk '{print $1}')"
[ "$actual" = "$expected" ] || fail "checksum mismatch for the downloaded agent (expected $expected, got $actual). Not installing."

# An agent that is already here is removed first, by the new program from the download directory (the
# code goes in the environment, not on the command line). One from before 0.5.9 has no protection and
# goes at once; one with protection needs a removal code from MuninnWard ("Remove agent"). Nothing is
# replaced before that has succeeded.
chmod 0755 "$tmp/muninnward-agent"
MUNINNWARD_REMOVAL_CODE="$removal_code" "$tmp/muninnward-agent" prepare || fail "the agent that is already installed was not removed, and nothing was changed."

mkdir -p "$INSTALL_DIR"
install -m 0755 -o root -g wheel "$tmp/muninnward-agent" "$INSTALL_DIR/muninnward-agent"

# The agent undoes its own installation when the service does not come up and connect; the program
# file goes with it, so a failed installation leaves nothing behind.
undo() {
  rm -f "$INSTALL_DIR/muninnward-agent"
  rmdir "$INSTALL_DIR" 2>/dev/null || true
  fail "the installation was not completed, and nothing was left on this machine."
}
if [ "$pair" -eq 1 ]; then
  "$INSTALL_DIR/muninnward-agent" pair --gateway "$gateway" --mode "$mode" || undo
elif [ -n "$org" ]; then
  "$INSTALL_DIR/muninnward-agent" install --agent-id "$agent_id" --gateway "$gateway" --org "$org" --mode "$mode" || undo
else
  "$INSTALL_DIR/muninnward-agent" install --agent-id "$agent_id" --gateway "$gateway" --mode "$mode" || undo
fi
echo "MuninnWard agent installed. It runs as the launchd daemons se.muninnward.agent (the core, no network) and se.muninnward.relay (the connection)."
