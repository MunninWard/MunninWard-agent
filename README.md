# MuninnWard monitoring agent

A background service that reports a machine's health to MuninnWard. It is written in Go: one
static binary per OS, with no runtime to install. The protocol is described in
the MuninnWard agent protocol docs.

| Path | Contents |
| --- | --- |
| `cmd/muninnward-agent` | CLI: `install`, `pair`, `run`, `status`, `uninstall`, `prepare`, `guard`, `version` |
| `internal/guard` | The guard: starts the service again after a stop nobody approved, and leaves a note for the agent to report |
| `internal/removal` | Removal codes and the proofs (signed order or revoked message) that let an agent be removed |
| `internal/protocol` | Wire types, signed texts, canonical JSON (checked against a fixture from the gateway) |
| `internal/identity` | Ed25519 key pair and assigned identity (files with mode 0600) |
| `internal/enroll` | `POST /v1/enroll` and pairing (`/v1/pair`) |
| `internal/config` | Settings; only applied after the platform's signature verifies |
| `internal/agent` | Connection, reconnect with backoff, heartbeats, configuration, sampling |
| `internal/thresholds` | Duration, cooldown and recovery of threshold events |
| `internal/logs` | Log events, severity filter, per-source rate limit, file tailing (rotation, truncation), read positions |
| `internal/buffer` | Disk FIFO for events that are not delivered yet (16 MiB cap, oldest dropped first) |
| `internal/metrics` | What is measured; each OS provides a `Collector` (`PortableCollector`: gopsutil, for Windows and macOS) |
| `internal/release` | Release manifest: signing, verification, versions |
| `internal/update` | Manual updates: verify, download, swap the binary, confirm or roll back |
| `cmd/release-manifest` | Release key generation and the signed `manifest.json` of a release (CI) |
| `platform` | The interface an OS implements |
| `linux/` | `/proc`/`/sys` metrics (read locally for thresholds, never sent), journald, syslog and file sources, systemd service |
| `windows/` | Windows service (SCM, restart on failure), ACL on the state directory, Event Log channels with bookmarks |
| `mac/` | launchd daemon, unified logging (`log stream`, with the gap filled by `log show` after a restart) |
| `installer/` | `install-linux.sh` (Linux), `install.ps1` (Windows) and `install.sh` (macOS). The agent always runs as a native service, never in a container |

To add an OS, create a package that implements `platform.Platform` and select it in
`cmd/muninnward-agent/platform_<os>.go`.

## Installing

The platform shows the install command for its current release, with all values filled in.
For the form of the command on each OS, see "Releases and updates" in
the MuninnWard agent protocol docs.

- **New agent (Create agent in a project):**
  - Linux (systemd, from 0.5.1): `curl -fsSL <release>/install-linux.sh | sudo MUNINNWARD_INSTALL_TOKEN=… sh -s -- --org … --agent-id … --gateway …`
    (as root on a machine without sudo, such as Proxmox, leave out `sudo`). The script checks the
    SHA-256 of the download.
  - Windows: in an elevated PowerShell, `$env:MUNINNWARD_INSTALL_TOKEN='…'; & ([scriptblock]::Create((irm <release>/install.ps1))) -Org … -AgentId … -Gateway …`
  - macOS: `curl -fsSL <release>/install.sh | sudo MUNINNWARD_INSTALL_TOKEN=… sh -s -- --org … --agent-id … --gateway …`

  The token works once and expires after an hour. It is passed in the environment, so it does
  not appear in the installer's arguments. The agent creates its own key pair, and from then on
  it uses that key.

- **Existing agent (Add existing agent):** run `muninnward-agent pair --gateway
  wss://agent.example.com` (or `install-linux.sh --pair` / `install.ps1 -Pair` / `install.sh --pair`) and enter the code
  it shows in the project.

### Protection (0.5.9)

- The agent is a **native service**, not Docker, and the installation needs root or Administrator (it stops before
  anything is changed otherwise).
- A **guard** (systemd timer, scheduled task, launchd job) starts the service again within seconds if it is stopped,
  disabled or removed, and the agent reports it as a critical event. The service and the guard are **locked** against
  manual stops and changes where the system can lock them.
- An installed agent is **removed only with the platform's approval**: `uninstall --code XXXX-XXXX` with a code created in
  MuninnWard (Access > Create removal code), or the signed message the platform sends when the agent is revoked or deleted.
  Running `uninstall` is reported as a critical event with or without a code.
- **Installing over an agent:** the installers remove an agent that is already there first (`prepare`). One from before
  0.5.9 goes at once; a protected one needs the code (`--removal-code` / `-RemovalCode` / `MUNINNWARD_REMOVAL_CODE`).
- Limit: someone with root can still undo the local protection (and the platform sees that happen). The protection makes it
  expensive and visible; it does not make it impossible.

### Core and relay (0.5.10)

The installation is two parts. The **core** (the `muninnward-agent` service, root/SYSTEM) holds the key, the buffer and the
collection and checks every order, and it has **no network** at all (a systemd unit with `IPAddressDeny=any`, a Windows
firewall rule on the service, a macOS sandbox). The **relay** (a service of its own with an account that has no rights, no
shell and no way to log in) holds the connection to MuninnWard and nothing else: it passes frames between the platform and
the core over a local socket (a named pipe on Windows) that only it can use. **Every frame is signed** in both directions
(Ed25519, with the agent's key and the platform's key), so a compromised relay can cut the connection but not read, change or
forge anything. Updates, name lookups and isolation go through the relay in the same way, and an isolated machine lets only
the relay's account reach the platform. A guard watches both services. `install` makes the split agent by default
(`--split=false` makes the whole agent of 0.5.9); an agent that is already installed is replaced by running the installer
again (with a removal code if it is protected). On macOS a small log helper runs `/usr/bin/log` for the core, because `log`
refuses to run inside a sandbox.

### Mode: prod or dev

`install` and `pair` take `--mode prod|dev` (`install.ps1 -Mode dev`, `MUNINNWARD_MODE=dev`).

- **prod** (default): only `wss://` and `https://`. An unencrypted address is refused before the
  install token is sent, and so is a redirect to one.
- **dev**: also allows `ws://`, for test installations only. The installer and the agent's log warn
  about it, the agent sends an `agent.mode.insecure` event at every start and the platform marks it.

An agent installed before modes existed becomes `dev` if it connects over `ws://` today (so an
update does not cut it off), otherwise `prod`. To move it to `prod`, install it again.

### Account inventory

The agent looks at the machine's local accounts every minute (settable in the platform) and sends a
snapshot when something changed, and once a day. The platform compares it with what it saw before.

| Per account | Linux | Windows | macOS |
|---|---|---|---|
| ID, name, type, groups, administrator | `/etc/passwd`, `/etc/group` | local users and groups | `dscl` |
| Disabled, password state (never the hash) | `/etc/shadow` | account flags | authentication authority |
| Shell, home directory | yes | home directory | yes |

From 0.5.2 each account also lists what it may do beyond its groups:

| Per account | Linux and macOS | Windows |
|---|---|---|
| Privileges | what `/etc/sudoers` and the files it includes grant | notable privileges and remote sign-in rights, own and through groups |
| SSH keys | `authorized_keys` files (also those `sshd_config` names) | the profile's `authorized_keys`, and `administrators_authorized_keys` |

A sudo rule that lets an account run every command as root makes it an administrator. Of an SSH key
only the type and SHA-256 fingerprint are sent, never the key or its comment. What cannot be read is
sent as unknown, so the platform does not take it for removed.

From 0.5.3 the snapshot also says who is logged in now: the account, the terminal or session number,
whether it is SSH, the console, a remote desktop or local, where it came from, since when, and
whether a Windows session is disconnected. Linux reads `/var/run/utmp`, macOS `/var/run/utmpx` and
Windows the terminal services. Never commands, processes or window titles. A machine that does not
allow it is reported as unknown, not as nobody.

On a Proxmox VE host from 0.5.4 the users of Proxmox itself (`/etc/pve/user.cfg`) are listed too, as
`name@realm` with their groups, roles (for example `PVEVMAdmin on /vms`) and API tokens. Administrator on `/`
makes an administrator. Passwords, token secrets, names and e-mail addresses are not read. Not yet tried on a
real Proxmox host.

On a domain member only local accounts are listed, plus domain accounts that are members of the
local Administrators group. Full names, comments, password hashes and keys are not collected.
Snapshots are signed with the agent key, and changed ones wait on disk (at most 50) while the
platform cannot be reached.

From 0.5.4 the agent also watches itself. At start and every hour it checks its program file, its service
definition (systemd unit and drop-ins, launchd plist, the Windows service) and the permissions of its key and
state directory. A change is reported once as an `error` event (`agent.integrity.binary_changed`,
`service_changed`, `permissions_changed`), and `agent.integrity.restored` when it is back. It does not repair
permissions by itself, so nothing is hidden. The platform compares the SHA-256 of the program file with the
signed release of the version and shows the result on the agent's page. When the agent stops it says why
(`agent.stopping`: service stop, system shutdown or update). On Windows the key is encrypted with DPAPI; after
that, going back to an older version by hand needs a reinstall. Someone who is root or SYSTEM on the machine
can still use the key and change the agent: these checks find careless changes, not a skilled attacker.

Updates are manual: **Update to X** on the agent's page. The agent verifies the signed release
with the key built into it, and rolls back by itself if the new version does not come up.

## Actions: the platform acts on the machine (0.5.5)

The platform can lock an account, end a session, block an address and isolate the machine. Which of them a machine accepts is
set **in the platform**, per agent, under *Response* in its settings (admins and managers only); all four are allowed by
default from 0.5.11. The setting travels in the signed configuration, so the agent checks it like any other setting, and it
cannot be set on the machine: there is no file or command for it (before 0.5.11 it was `actions allow` and a file, which
older agents keep using).

```
muninnward-agent actions status             # shows what the platform allows
muninnward-agent actions release-isolation  # lifts an isolation from the machine
```

An agent in `dev` mode (test installations, where the connection may be unencrypted) carries out actions like any other from
0.5.12: the orders are signed, but what is sent can be read on the network. Never root or
Administrator, never the last administrator and never the platform's own address. Isolating shuts down every network
adapter behind a firewall lock that only lets the agent's own connection to the platform through, and it is put back if
an adapter comes up or the machine restarts. `release-isolation` ends it from the machine. Protocol and limits:
`docs/agent-protocol.md` and `docs/security.md` in the main repository.

## Persistence (0.5.6)

The agent lists what lets a program come back (services, scheduled jobs, autostart entries) and a few key files (`sshd_config`,
PAM, `ld.so.preload`, the hosts file, shell start files) every five minutes. A file is sent as a checksum, a command line only
after URL logins, passwords and tokens are masked. The platform reports what is new or changes. Turn it off, change the
interval or add files to watch in the machine's settings in the platform (`persistence`). Windows reads the registry,
services and the task files; macOS reads launchd, crontabs and login items. Details: `docs/agent-protocol.md` in the main
repository.

## Ports and packages (0.5.7)

The agent reports the ports the machine listens on (the program that owns each, never its command line) and the packages it
has installed, every five minutes. The platform reports a new listening port and can match the packages against known
vulnerabilities (only if the operator has turned that on). Turn it off or change the interval in the machine's settings
(`exposure`). Linux reads `/proc` and dpkg, apk or rpm; Windows reads the owner-PID tables and the uninstall registry keys;
macOS reads `lsof`, `/Applications` and Homebrew. Details: `docs/agent-protocol.md` in the main repository.

## Security checks (0.5.8)

The agent checks how well the machine is hardened and sends one result per check (passing, failing, unknown or not
applicable, with one short word it found), every hour. **It only reads settings; it never changes anything.** The platform
reports what fails and what gets worse, and admins and managers can accept a failing check with a reason. Checks: SSH root
login, empty passwords and password logins (only where an SSH server runs), the host firewall, disk encryption (Linux and
macOS; Windows stays unknown), antivirus (Windows), AppArmor or SELinux (Linux), Gatekeeper and SIP (macOS), UAC, LSA
protection, RDP network-level authentication and SMBv1 (Windows), Secure Boot and automatic updates. A check the agent cannot
read is unknown, never passing. Turn it off or change the interval in the machine's settings (`posture`). Details:
`docs/agent-protocol.md` in the main repository.

## Releasing

The agent stays on `0.5.x` (`0.5.1`, `0.5.2`, …). Do not raise it to `0.6.0` without an explicit
decision to do so.

1. Raise `VERSION` (for example `0.5.1`), and `BUNDLED_AGENT_VERSION` in the MuninnWard backend
   (`apps/backend/src/modules/host-agents/releases.ts`) to match.
2. Merge, then push the tag `agent-v0.5.1`. The `Agent release` workflow (`.github/workflows/release.yml`)
   builds, signs and publishes the GitHub release.
3. Deploy the backend. Its install commands and **Update** button then offer the new version.

One-time setup: create the release key with `go run ./cmd/release-manifest -keygen`. Store the
seed as the secret `AGENT_RELEASE_SIGNING_KEY` and the public key as the variable
`AGENT_RELEASE_PUBLIC_KEY`, then set `AGENT_RELEASE_PUBLIC_KEY` on the API and the gateway.
Code signing is turned on with `AGENT_SIGN_WINDOWS` / `AGENT_SIGN_MACOS` once the certificates
are in the secrets (see the workflow).

## Developing

Go is run through Docker, so a local Go install is not needed:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.26-alpine sh -c "gofmt -l . ; go vet ./... && go test ./..."
docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 golang:1.26-alpine \
  go build -ldflags "-X main.version=$(cat VERSION)-dev" -o bin/muninnward-agent ./cmd/muninnward-agent
```

To regenerate the protocol fixture after changing the gateway's signing, see
`internal/protocol/testdata/config_fixture.json`. It is produced with the backend's
`loadConfigSigner`, `configSignaturePayload` and `canonicalJson`.

The release workflow needs the secret `AGENT_RELEASE_SIGNING_KEY` and the variable `AGENT_RELEASE_PUBLIC_KEY` on this
repository (create the pair with `go run ./cmd/release-manifest -keygen`). The same public key goes into the
backend as `AGENT_RELEASE_PUBLIC_KEY`.

## License

[PolyForm Internal Use License 1.0.0](LICENSE.md). You may download, use and modify the agent for the internal
operations of you and your company. You may not distribute, sell or sublicense it, or modified versions of it.
The software comes as is, without warranty, and the licensor is not liable for how it is used.
