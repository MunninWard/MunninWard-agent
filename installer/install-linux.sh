#!/bin/sh
# MuninnWard monitoring agent installer for Linux with systemd, without Docker (published with each
# release; the release pipeline fills in the version and the SHA-256 of each binary).
#
# New agent (command shown when an agent is created in a project):
#   curl -fsSL <release>/install-linux.sh | sudo MUNINNWARD_INSTALL_TOKEN='<token>' sh -s -- \
#     --agent-id <id> --gateway wss://agent.example.com --org <org>
#
# --mode dev (test installations only) also allows an unencrypted ws:// gateway.
#
# Existing agent ("Add existing agent", shows a pairing code):
#   curl -fsSL <release>/install-linux.sh | sudo sh -s -- --pair --gateway wss://agent.example.com
#
# An agent that is already installed on the machine is removed first. One from before 0.5.9 has no
# protection and goes at once. One with protection needs a removal code, created in MuninnWard under
# "Remove agent" (valid for 10 minutes, usable once):
#   ... sh -s -- --agent-id <id> --gateway wss://agent.example.com --removal-code XXXX-XXXX
# Without --removal-code the code is asked for on the terminal. Either way the attempt is reported to
# the platform as a critical event.
#
# As root on a machine without sudo (such as Proxmox), leave out "sudo".
# The token is read from MUNINNWARD_INSTALL_TOKEN so it does not appear in the process list; it
# works once and expires within an hour anyway.
set -eu

VERSION='__AGENT_VERSION__'
SHA256_AMD64='__SHA256_LINUX_AMD64__'
SHA256_ARM64='__SHA256_LINUX_ARM64__'
BASE_URL="${MUNINNWARD_RELEASE_URL:-https://github.com/MunninWard/MunninWard-agent/releases/download/agent-v$VERSION}"
BASE_URL="${BASE_URL%/}"
# The binary lives in a directory of its own (the service may write there to update itself);
# /usr/local/bin/muninnward-agent links to it.
TARGET_DIR=/usr/local/lib/muninnward-agent
TARGET="$TARGET_DIR/muninnward-agent"
LINK=/usr/local/bin/muninnward-agent

fail() {
  echo "muninnward: $*" >&2
  exit 1
}

# The installation failed after the program file was put in place: remove it again.
undo() {
  rm -f "$TARGET" "$LINK" "$TARGET.new" "$LINK.new"
  rmdir "$TARGET_DIR" 2>/dev/null || true
  fail "the installation was not completed, and nothing was left on this machine."
}

# Everything runs in main, so a download that stops halfway runs nothing.
main() {
  agent_id='' gateway='' org='' mode='prod' pair=0 removal_code=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --agent-id | --gateway | --org | --mode | --removal-code)
        [ $# -ge 2 ] || fail "$1 needs a value."
        case "$1" in
          --agent-id) agent_id="$2" ;;
          --gateway) gateway="$2" ;;
          --org) org="$2" ;;
          --mode) mode="$2" ;;
          --removal-code) removal_code="$2" ;;
        esac
        shift 2
        ;;
      --pair) pair=1; shift ;;
      *) fail "unknown option $1" ;;
    esac
  done

  [ "$(uname -s)" = Linux ] || fail "this installer is for Linux."
  [ "$(id -u)" -eq 0 ] || fail "run it as root (with sudo)."
  [ -d /run/systemd/system ] || fail "this machine does not run systemd."
  command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required."
  [ -n "$gateway" ] || fail "--gateway is required."
  case "$mode" in prod | dev) ;; *) fail "--mode is prod or dev." ;; esac
  if [ "$pair" -eq 0 ]; then
    [ -n "$agent_id" ] || fail "--agent-id is required (or use --pair for an existing agent)."
    [ -n "${MUNINNWARD_INSTALL_TOKEN:-}" ] || fail "set MUNINNWARD_INSTALL_TOKEN to the install token shown in MuninnWard."
  fi

  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64; expected="$SHA256_AMD64" ;;
    aarch64 | arm64) arch=arm64; expected="$SHA256_ARM64" ;;
    *) fail "unsupported architecture $(uname -m)." ;;
  esac
  case "$expected" in __*) fail "this installer has no release hash for linux/$arch." ;; esac

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading MuninnWard agent $VERSION ($arch)..."
  curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/muninnward-agent" "$BASE_URL/muninnward-agent-linux-$arch" ||
    fail "download failed."
  actual="$(sha256sum "$tmp/muninnward-agent" | awk '{print $1}')"
  [ "$actual" = "$expected" ] || fail "checksum mismatch for the downloaded agent (expected $expected, got $actual). Not installing."

  # An agent that is already here is removed first, by the new program from the download directory
  # (the code goes in the environment, not on the command line). Nothing is replaced before that has
  # succeeded: a protected agent is not overwritten by running the installer.
  chmod 0755 "$tmp/muninnward-agent"
  MUNINNWARD_REMOVAL_CODE="$removal_code" "$tmp/muninnward-agent" prepare || fail "the agent that is already installed was not removed, and nothing was changed."

  # Copy next to the target, then rename (a running agent keeps its old inode).
  mkdir -p "$TARGET_DIR" "$(dirname "$LINK")"
  chmod 0755 "$TARGET_DIR"
  cp "$tmp/muninnward-agent" "$TARGET.new"
  chmod 0755 "$TARGET.new"
  mv -f "$TARGET.new" "$TARGET"
  ln -sfn "$TARGET" "$LINK.new"
  mv -f "$LINK.new" "$LINK"

  # The agent undoes its own installation when the service does not come up and connect; the
  # program file goes with it, so a failed installation leaves nothing behind.
  if [ "$pair" -eq 1 ]; then
    "$TARGET" pair --gateway "$gateway" --mode "$mode" || undo
  elif [ -n "$org" ]; then
    "$TARGET" install --agent-id "$agent_id" --gateway "$gateway" --org "$org" --mode "$mode" || undo
  else
    "$TARGET" install --agent-id "$agent_id" --gateway "$gateway" --mode "$mode" || undo
  fi
  echo "MuninnWard agent installed. It runs as the systemd services muninnward-agent (the core, no network) and muninnward-relay (the connection)."
}

main "$@"
