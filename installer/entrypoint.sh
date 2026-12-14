#!/bin/sh
# Installs the MuninnWard agent on the Linux host this container was started on
# (docker run --privileged --pid=host -v /:/host ...), then hands over to the host's systemd.
set -eu

HOST_ROOT=/host
# The binary lives in a directory of its own (the service may write there to update itself);
# /usr/local/bin/muninnward-agent links to it.
TARGET_DIR=/usr/local/lib/muninnward-agent
TARGET=$TARGET_DIR/muninnward-agent
LINK=/usr/local/bin/muninnward-agent
BINARY=/opt/muninnward/muninnward-agent

case "${1:-}" in
  install|pair) ;;
  version) exec "$BINARY" version ;;
  *)
    echo "usage: get-agent install --org ID --agent-id ID --gateway URL --token TOKEN [--mode prod|dev]" >&2
    echo "       get-agent pair --gateway URL [--mode prod|dev]" >&2
    exit 2
    ;;
esac

if [ ! -d "$HOST_ROOT/etc" ] || [ ! -d "$HOST_ROOT/proc/1" ]; then
  echo "error: run with --privileged --pid=host -v /:/host so the agent can be installed on the host" >&2
  exit 1
fi

# Copy atomically next to the target, then rename (a running agent keeps its old inode).
install -d -m 0755 "$HOST_ROOT$TARGET_DIR" "$HOST_ROOT/usr/local/bin"
cp "$BINARY" "$HOST_ROOT$TARGET.new"
chmod 0755 "$HOST_ROOT$TARGET.new"
mv "$HOST_ROOT$TARGET.new" "$HOST_ROOT$TARGET"
ln -sfn "$TARGET" "$HOST_ROOT$LINK.new"
mv -f "$HOST_ROOT$LINK.new" "$HOST_ROOT$LINK"

# Run the agent inside the host's namespaces: it enrols, writes its state under
# /var/lib/muninnward-agent and registers the systemd service on the host itself.
exec nsenter --target 1 --mount --uts --ipc --net --pid -- "$TARGET" "$@"
