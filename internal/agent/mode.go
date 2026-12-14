package agent

import "github.com/MunninWard/MunninWard-agent/internal/identity"

// settleMode gives an agent installed before modes existed its mode and stores it, so an
// update never cuts off a machine that connects over ws today.
func (a *Agent) settleMode() {
	state, chosen := a.state.SettleMode()
	a.state = state
	if !chosen {
		return
	}
	if err := a.Store.SaveState(a.state); err != nil {
		// The same mode is chosen again at the next start.
		a.Logger.Error("could not store the agent mode", "err", err)
	}
}

// warnAboutMode reports, once per start, that the agent runs in development mode.
func (a *Agent) warnAboutMode() {
	if a.state.Mode != identity.ModeDev {
		return
	}
	severity, message := "info", "Monitoring agent runs in development mode"
	if identity.Insecure(a.state.ConnectURL) {
		severity, message = "warning", "Monitoring agent runs in development mode: the connection to the platform is not encrypted"
		a.Logger.Warn("development mode: the connection to the platform is not encrypted", "connectUrl", a.state.ConnectURL)
	}
	a.agentEvent("agent.mode.insecure", severity, message, map[string]any{"mode": a.state.Mode})
}
