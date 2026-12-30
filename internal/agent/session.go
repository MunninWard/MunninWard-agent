package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/MunninWard/MunninWard-agent/internal/config"
	"github.com/MunninWard/MunninWard-agent/internal/identity"
	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/protocol"
	"github.com/MunninWard/MunninWard-agent/internal/ratelimit"
	"github.com/MunninWard/MunninWard-agent/internal/secure"
	"github.com/MunninWard/MunninWard-agent/internal/transport"
)

const (
	flushMaxBytes     = 768 * 1024
	defaultRetryAfter = time.Minute
	handshakeTimeout  = 15 * time.Second
	writeTimeout      = 10 * time.Second
	// Pending events are checked every second (sent only when something waits).
	flushInterval = time.Second
	flushBatch    = 100
	logsIDPrefix  = "logs-"
)

func (a *Agent) send(ctx context.Context, conn transport.Conn, kind, id string, payload any) error {
	envelope, err := protocol.NewEnvelope(kind, id, payload)
	if err != nil {
		return fmt.Errorf("encode %s: %w", kind, err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode %s: %w", kind, err)
	}
	writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	if err := conn.Write(writeCtx, websocket.MessageText, encoded); err != nil {
		return fmt.Errorf("send %s: %w", kind, err)
	}
	return nil
}

func read(ctx context.Context, conn transport.Conn) (protocol.Envelope, error) {
	var envelope protocol.Envelope
	kind, data, err := conn.Read(ctx)
	if err != nil {
		return envelope, fmt.Errorf("read: %w", err)
	}
	if kind != websocket.MessageText {
		return envelope, errors.New("unexpected binary frame")
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return envelope, fmt.Errorf("invalid frame: %w", err)
	}
	return envelope, nil
}

// closeError maps the gateway's "forbidden" close code. The close alone is not proof that the agent
// is revoked (only a signed revoked message is), so the agent reports it and tries again.
func closeError(err error) error {
	if websocket.CloseStatus(err) == protocol.CloseForbidden {
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	}
	return err
}

// session runs one connection. connected reports whether authentication succeeded (the
// reconnect backoff starts over then); onConnected runs right after it.
func (a *Agent) session(ctx context.Context, onConnected func()) (connected bool, err error) {
	// A signal from before this attempt is about an older connection.
	reconnect := a.reconnectSignal()
	select {
	case <-reconnect:
	default:
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := identity.CheckURL(a.state.Mode, a.state.ConnectURL); err != nil {
		return false, fmt.Errorf("connect: %w", err)
	}
	connector := a.Connector
	if connector == nil {
		connector = transport.Direct{}
	}
	conn, err := connector.Connect(dialCtx, transport.Params{
		URL: a.state.ConnectURL, Mode: a.state.Mode, UserAgent: "muninnward-agent/" + a.Version, Pins: a.pinnedAddrs(),
	})
	if err != nil {
		return false, fmt.Errorf("connect: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(4 << 20)

	// Handshake: hello (nonce) -> auth (signature) -> auth.ok.
	greeting, err := secure.ReadHello(dialCtx, conn, a.requireSigned(), a.noteViolation)
	if err != nil {
		return false, closeError(fmt.Errorf("handshake: %w", err))
	}
	h := greeting.Hello
	timestamp := time.Now().UnixMilli()
	version := a.Version
	authKey := a.key
	usingNext := a.tryNext && a.nextKey != nil
	if usingNext {
		authKey = a.nextKey
	}
	auth := protocol.Auth{
		AgentID:      a.state.AgentID,
		Timestamp:    timestamp,
		Signature:    identity.Sign(authKey, protocol.AuthChallenge(h.Nonce, a.state.AgentID, timestamp)),
		AgentVersion: &version,
		ConfigKey:    a.state.ConfigSigningKey,
	}
	var signed *secure.Conn
	if greeting.Signed {
		// From here every frame is signed, both ways. The mode and the agent's nonce are part of what the
		// auth signature covers, so nobody can change them on the way.
		agentNonce, err := newAgentNonce()
		if err != nil {
			return false, err
		}
		keys, err := a.signedFrameKeys(h.Nonce, agentNonce, authKey)
		if err != nil {
			return false, err
		}
		auth.Frames, auth.AgentNonce = protocol.FramesSigned, agentNonce
		auth.Signature = identity.Sign(authKey, protocol.AuthChallengeSigned(h.Nonce, a.state.AgentID, timestamp, agentNonce))
		signed = secure.New(conn, keys, a.noteViolation)
		// The auth message proves itself with its own signature and is sent as it is; the frames start after it.
	}
	if err := a.send(dialCtx, conn, "auth", "", auth); err != nil {
		return false, err
	}
	if signed != nil {
		// "revoked" is the one answer that proves itself and may come without a frame.
		signed.AllowPlainOnce("revoked")
		conn = signed
	}
	reply, err := read(dialCtx, conn)
	if err != nil {
		// A rotation may have been switched by the platform before the agent stored the result:
		// the next attempt tries the pending key (and the one after that the old key again).
		if websocket.CloseStatus(err) == protocol.CloseUnauthorized && a.nextKey != nil {
			a.tryNext = !a.tryNext
		}
		return false, closeError(err)
	}
	if reply.Type == "revoked" {
		return false, a.checkRevoked(reply.Payload)
	}
	if reply.Type != "auth.ok" {
		return false, fmt.Errorf("handshake: unexpected %q", reply.Type)
	}
	var ok protocol.AuthOK
	if err := json.Unmarshal(reply.Payload, &ok); err != nil {
		return false, fmt.Errorf("handshake: invalid auth.ok: %w", err)
	}
	a.Logger.Info("connected", "agentId", a.state.AgentID, "configVersion", ok.ConfigVersion, "signedFrames", signed != nil)
	a.markConnected()
	if signed != nil {
		a.pinSignedFrames()
	}
	a.reportViolations()
	if usingNext {
		// The platform already has the rotated key: make it the agent's key.
		if err := a.Store.PromoteNextKey(); err != nil {
			// The session works with the new key; the next start tries it again.
			a.Logger.Error("could not store the rotated key", "err", err)
		} else {
			a.key, a.nextKey, a.tryNext = a.nextKey, nil, false
			a.agentEvent("agent.key.rotated", "info", "The agent key was replaced", nil)
		}
	}
	if onConnected != nil {
		onConnected()
	}

	// Reader: frames go to a channel so the main loop can also run timers. It stops with the
	// session (the deferred cancel and CloseNow end the blocked read).
	// The reader outlives a cancelled ctx: a stopping agent still delivers its last events and
	// reads the answer. The deferred stop ends it with the session.
	sessionCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	frames := make(chan protocol.Envelope, 16)
	readErr := make(chan error, 1)
	go func() {
		defer logging.Recover("session reader")
		// A panic ends the session with an error (it reconnects) instead of leaving it deaf.
		readErr <- logging.Catch("session reader", func() error {
			for {
				envelope, err := read(sessionCtx, conn)
				if err != nil {
					return err
				}
				select {
				case frames <- envelope:
				case <-sessionCtx.Done():
					return sessionCtx.Err()
				}
			}
		})
	}()

	heartbeatEvery := time.Duration(max(ok.HeartbeatIntervalSec, 10)) * time.Second
	heartbeat := time.NewTicker(heartbeatEvery)
	defer heartbeat.Stop()
	flush := time.NewTicker(flushInterval)
	defer flush.Stop()
	inflight := false
	// When the snapshot that waits for an answer was sent (zero: none).
	var inventorySentAt, persistenceSentAt, exposureSentAt, postureSentAt time.Time
	inventorySupported := slices.Contains(ok.Features, protocol.FeatureInventory)
	persistenceSupported := slices.Contains(ok.Features, protocol.FeaturePersistence)
	exposureSupported := slices.Contains(ok.Features, protocol.FeatureExposure)
	postureSupported := slices.Contains(ok.Features, protocol.FeaturePosture)
	removalSupported := slices.Contains(ok.Features, protocol.FeatureRemoval)
	if slices.Contains(ok.Features, protocol.FeatureProtection) {
		// The file that remembers the last stop nobody approved is read before the first heartbeat too.
		if at := a.readUnauthorized(); !at.IsZero() && a.unauthorizedAt.Load() == 0 {
			a.unauthorizedAt.Store(at.Unix())
		}
	}

	sendHeartbeat := func() error {
		_, applied := a.Config()
		var appliedPtr *int
		if applied > 0 {
			appliedPtr = &applied
		}
		mode := ""
		if slices.Contains(ok.Features, protocol.FeatureMode) {
			mode = a.state.Mode
		}
		var binarySHA, platformName string
		if slices.Contains(ok.Features, protocol.FeatureIntegrity) && a.binarySHA256 != "" {
			binarySHA, platformName = a.binarySHA256, runtime.GOOS+"/"+runtime.GOARCH
		}
		var actions *[]string
		var isolatedNow *bool
		if slices.Contains(ok.Features, protocol.FeatureResponse) {
			list := a.allowedActions()
			actions = &list
			state := a.isolated()
			isolatedNow = &state
		}
		var protection *protocol.Protection
		if slices.Contains(ok.Features, protocol.FeatureProtection) {
			if protection = a.protection.Load(); protection == nil {
				// The first heartbeat can come before the protection loop has looked.
				a.refreshProtection()
				protection = a.protection.Load()
			}
		}
		return a.send(ctx, conn, "heartbeat", "", protocol.Heartbeat{
			Protection:           protection,
			Actions:              actions,
			Isolated:             isolatedNow,
			Mode:                 mode,
			BinarySHA256:         binarySHA,
			Platform:             platformName,
			AgentVersion:         &version,
			AppliedConfigVersion: appliedPtr,
			Buffered:             a.buffer.Pending(),
			UptimeSec:            int64(time.Since(a.started).Seconds()),
		})
	}
	// flushWith sends the oldest buffered events; sendCtx is ctx, or a fresh one while stopping.
	flushWith := func(sendCtx context.Context) error {
		a.reportDrops()
		if inflight || time.Now().Before(a.flushPausedUntil()) {
			return nil
		}
		records, err := a.buffer.Peek(flushBatch)
		if err != nil {
			return fmt.Errorf("read buffered events: %w", err)
		}
		if len(records) == 0 {
			return nil
		}
		// Stay well below the gateway's message limit (1 MiB).
		events := make([]json.RawMessage, 0, len(records))
		size := 0
		last := records[0].Seq
		for _, record := range records {
			if len(events) > 0 && size+len(record.Data) > flushMaxBytes {
				break
			}
			events = append(events, record.Data)
			size += len(record.Data)
			last = record.Seq
		}
		// Server-set limits: a batch that does not fit waits in the buffer for a later try.
		limits := a.rateLimitsFor(sendCtx)
		limits.Touch(sendCtx)
		if wait := limits.Reserve(ratelimit.EventsPolicyKey, len(events)); wait > 0 {
			a.pauseFlush(wait)
			return nil
		}
		inflight = true
		return a.send(sendCtx, conn, "logs.batch", logsIDPrefix+strconv.FormatUint(last, 10), protocol.LogsBatch{Seq: last, Events: events})
	}
	flushBuffer := func() error { return flushWith(ctx) }

	// The outcome of an update goes before the first heartbeat: the gateway offers pending
	// updates only after that heartbeat, so a rolled-back version is not offered the same
	// release again.
	if err := a.reportUpdate(ctx, conn); err != nil {
		return true, err
	}
	if err := sendHeartbeat(); err != nil {
		return true, err
	}
	// Deliver what was buffered during the outage right away.
	if err := flushBuffer(); err != nil {
		return true, err
	}
	if ok.RotateKey {
		if err := a.startKeyRotation(ctx, conn, h.Nonce); err != nil {
			return true, err
		}
	}
	for {
		select {
		case <-ctx.Done():
			a.announceStop(ctx, conn, frames, readErr, &inflight, flushWith)
			_ = conn.Close(websocket.StatusNormalClosure, "agent stopping")
			return true, ctx.Err()
		case err := <-readErr:
			// A revoked message is followed by the close: the message is the proof, so look for it.
			if websocket.CloseStatus(err) == protocol.CloseForbidden {
				for {
					select {
					case frame := <-frames:
						if frame.Type == "revoked" {
							return true, a.checkRevoked(frame.Payload)
						}
						continue
					default:
					}
					break
				}
			}
			return true, closeError(err)
		case request := <-a.removalRequests:
			if err := a.sendRemoval(ctx, conn, request, removalSupported, flushBuffer); err != nil {
				return true, err
			}
		case <-reconnect:
			return true, errors.New("the network adapters changed")
		case <-heartbeat.C:
			if err := sendHeartbeat(); err != nil {
				return true, err
			}
		case <-flush.C:
			if err := flushBuffer(); err != nil {
				return true, err
			}
			if inventorySupported {
				if err := a.sendInventory(ctx, conn, &inventorySentAt); err != nil {
					return true, err
				}
			}
			if persistenceSupported {
				if err := a.sendPersistence(ctx, conn, &persistenceSentAt); err != nil {
					return true, err
				}
			}
			if exposureSupported {
				if err := a.sendExposure(ctx, conn, &exposureSentAt); err != nil {
					return true, err
				}
			}
			if postureSupported {
				if err := a.sendPosture(ctx, conn, &postureSentAt); err != nil {
					return true, err
				}
			}
		case result := <-a.updateDone:
			if err := a.finishUpdate(ctx, conn, result); err != nil {
				return true, err
			}
		case frame := <-frames:
			if frame.Type == "key.rotate.request" {
				if err := a.startKeyRotation(ctx, conn, h.Nonce); err != nil {
					return true, err
				}
				continue
			}
			if frame.Type == "ack" && a.inventoryReply(frame.ID, nil, &inventorySentAt) {
				continue
			}
			if frame.Type == "ack" && a.persistenceReply(frame.ID, nil, &persistenceSentAt) {
				continue
			}
			if frame.Type == "ack" && a.exposureReply(frame.ID, nil, &exposureSentAt) {
				continue
			}
			if frame.Type == "ack" && a.postureReply(frame.ID, nil, &postureSentAt) {
				continue
			}
			if frame.Type == "error" && strings.HasPrefix(frame.ID, postureIDPrefix) {
				var refused protocol.ErrorMessage
				if err := json.Unmarshal(frame.Payload, &refused); err != nil {
					a.Logger.Warn("invalid error frame", "id", frame.ID, "err", err)
				}
				a.postureReply(frame.ID, &refused, &postureSentAt)
				continue
			}
			if frame.Type == "error" && strings.HasPrefix(frame.ID, exposureIDPrefix) {
				var refused protocol.ErrorMessage
				if err := json.Unmarshal(frame.Payload, &refused); err != nil {
					a.Logger.Warn("invalid error frame", "id", frame.ID, "err", err)
				}
				a.exposureReply(frame.ID, &refused, &exposureSentAt)
				continue
			}
			if frame.Type == "error" && strings.HasPrefix(frame.ID, persistenceIDPrefix) {
				var refused protocol.ErrorMessage
				if err := json.Unmarshal(frame.Payload, &refused); err != nil {
					a.Logger.Warn("invalid error frame", "id", frame.ID, "err", err)
				}
				a.persistenceReply(frame.ID, &refused, &persistenceSentAt)
				continue
			}
			if frame.Type == "error" && strings.HasPrefix(frame.ID, inventoryIDPrefix) {
				var refused protocol.ErrorMessage
				if err := json.Unmarshal(frame.Payload, &refused); err != nil {
					a.Logger.Warn("invalid error frame", "id", frame.ID, "err", err)
				}
				a.inventoryReply(frame.ID, &refused, &inventorySentAt)
				continue
			}
			if err := a.handle(ctx, conn, frame, &inflight); err != nil {
				return true, err
			}
			// After an ack, send the next batch right away when more is waiting.
			if !inflight && frame.Type == "ack" && a.buffer.Pending() > 0 {
				if err := flushBuffer(); err != nil {
					return true, err
				}
			}
		}
	}
}

func (a *Agent) handle(ctx context.Context, conn transport.Conn, frame protocol.Envelope, inflight *bool) error {
	switch frame.Type {
	case "config":
		var signed config.Signed
		if err := json.Unmarshal(frame.Payload, &signed); err != nil {
			return fmt.Errorf("invalid config frame: %w", err)
		}
		if err := a.applyConfig(signed); err != nil {
			a.Logger.Error("configuration rejected", "version", signed.Version, "err", err)
			message := err.Error()
			a.agentEvent("agent.config.rejected", "error",
				fmt.Sprintf("Settings version %d were not applied: %s", signed.Version, message),
				map[string]any{"version": signed.Version})
			if len(message) > 500 {
				message = message[:500]
			}
			return a.send(ctx, conn, "config.ack", "", protocol.ConfigAck{Version: max(signed.Version, 1), Applied: false, Error: &message})
		}
		return a.send(ctx, conn, "config.ack", "", protocol.ConfigAck{Version: signed.Version, Applied: true})
	case "ack":
		if seq, ok := strings.CutPrefix(frame.ID, logsIDPrefix); ok {
			*inflight = false
			value, err := strconv.ParseUint(seq, 10, 64)
			if err != nil {
				a.Logger.Warn("ignoring ack with an invalid sequence", "id", frame.ID)
				return nil
			}
			if err := a.buffer.Ack(value); err != nil {
				return fmt.Errorf("ack buffered events up to %d: %w", value, err)
			}
		}
	case "error":
		var message protocol.ErrorMessage
		if err := json.Unmarshal(frame.Payload, &message); err != nil {
			a.Logger.Warn("invalid error frame", "id", frame.ID, "err", err)
		}
		if strings.HasPrefix(frame.ID, logsIDPrefix) {
			*inflight = false
			// Quota, rate limit or a temporary problem: the events stay buffered and the same
			// batch is sent again after the time the gateway asked for.
			wait := time.Duration(message.RetryAfterSec) * time.Second
			if wait <= 0 {
				wait = defaultRetryAfter
			}
			a.pauseFlush(wait)
			if message.Code == "rate_limited" {
				// The limits may have changed: fetch them again (shared with any fetch already running).
				a.rateLimitsFor(context.Background()).Trigger(context.Background())
			}
			a.Logger.Warn("gateway did not store events; retrying later", "code", message.Code, "in", wait)
			return nil
		}
		a.Logger.Warn("gateway error", "code", message.Code, "message", message.Message)
	case "key.rotated":
		var rotated protocol.KeyRotated
		if err := json.Unmarshal(frame.Payload, &rotated); err != nil {
			return fmt.Errorf("invalid key.rotated frame: %w", err)
		}
		if a.nextKey != nil && rotated.PublicKey == identity.PublicKey(a.nextKey) {
			if err := a.Store.PromoteNextKey(); err != nil {
				a.tryNext = true // the platform has the new key: authenticate with it next time
				return fmt.Errorf("store the rotated key: %w", err)
			}
			a.key, a.nextKey = a.nextKey, nil
			a.agentEvent("agent.key.rotated", "info", "The agent key was replaced", nil)
			a.Logger.Info("agent key rotated")
		}
	case "signing_key.update":
		var update protocol.SigningKeyUpdate
		if err := json.Unmarshal(frame.Payload, &update); err != nil {
			return fmt.Errorf("invalid signing_key.update frame: %w", err)
		}
		if err := a.acceptSigningKey(update); err != nil {
			a.Logger.Error("signing key update rejected", "err", err)
			a.agentEvent("agent.signing_key.rejected", "error", "A configuration signing key update did not verify: "+err.Error(), nil)
			return nil
		}
		return a.send(ctx, conn, "signing_key.ack", "", protocol.SigningKeyAck{PublicKey: update.PublicKey})
	case "update":
		var offer protocol.Update
		if err := json.Unmarshal(frame.Payload, &offer); err != nil || offer.Version == "" {
			a.Logger.Warn("invalid update offer")
			return nil
		}
		return a.startUpdate(ctx, conn, offer)
	case "action.order":
		a.handleOrder(ctx, conn, frame)
	case "revoked":
		return a.checkRevoked(frame.Payload)
	case "removal.denied":
		a.handleRemovalDenied(frame)
	}
	return nil
}

// startKeyRotation creates a new key, keeps it on disk as pending, and asks the platform to switch.
func (a *Agent) startKeyRotation(ctx context.Context, conn transport.Conn, nonce string) error {
	next, err := identity.NewKey()
	if err != nil {
		return fmt.Errorf("create rotated key: %w", err)
	}
	if err := a.Store.SaveNextKey(next); err != nil {
		a.Logger.Error("could not store the new key; not rotating", "err", err)
		return nil
	}
	a.nextKey = next
	publicKey := identity.PublicKey(next)
	return a.send(ctx, conn, "key.rotate", "", protocol.KeyRotate{
		PublicKey: publicKey,
		Proof:     identity.Sign(next, protocol.KeyRotationProof(nonce, a.state.AgentID, publicKey)),
	})
}

// acceptSigningKey pins a new configuration signing key, if the pinned key signed it.
func (a *Agent) acceptSigningKey(update protocol.SigningKeyUpdate) error {
	pinned, err := base64.RawURLEncoding.DecodeString(a.state.ConfigSigningKey)
	if err != nil || len(pinned) != ed25519.PublicKeySize {
		return errors.New("pinned key is invalid")
	}
	fresh, err := base64.RawURLEncoding.DecodeString(update.PublicKey)
	if err != nil || len(fresh) != ed25519.PublicKeySize {
		return errors.New("new key is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(update.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pinned), []byte(protocol.SigningKeyUpdatePayload(a.state.AgentID, update.PublicKey)), signature) {
		return errors.New("signature does not verify")
	}
	state := a.state
	state.ConfigSigningKey = update.PublicKey
	if err := a.Store.SaveState(state); err != nil {
		return fmt.Errorf("save the new signing key: %w", err)
	}
	a.state = state
	a.Logger.Info("configuration signing key updated")
	return nil
}

func (a *Agent) pauseFlush(wait time.Duration) {
	a.mu.Lock()
	a.pauseFlushUntil = time.Now().Add(wait)
	a.mu.Unlock()
}

func (a *Agent) flushPausedUntil() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pauseFlushUntil
}
