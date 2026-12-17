package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
)

// ConnectedFile is written to the state directory each time the agent authenticates with the
// platform. The installer removes it before it starts the service and waits for it to come back:
// an agent that never connects is a machine nobody is watching, and the installation is undone.
const ConnectedFile = "connected.json"

type connectedMarker struct {
	At time.Time `json:"at"`
}

// markConnected records that this process authenticated with the platform.
func (a *Agent) markConnected() {
	defer func() { _ = recover() }()
	encoded, err := json.Marshal(connectedMarker{At: time.Now().UTC()})
	if err != nil {
		return
	}
	if err := a.Store.WriteFile(ConnectedFile, encoded); err != nil {
		a.Logger.Warn("could not record the connection", "err", err)
	}
}

// ForgetConnected removes the marker (before a service is started).
func ForgetConnected(store identity.Store) {
	_ = os.Remove(filepath.Join(store.Dir, ConnectedFile))
}

// HasConnected says whether an agent authenticated with the platform since the marker was last removed.
func HasConnected(store identity.Store) bool {
	raw, err := store.ReadFile(ConnectedFile)
	if err != nil {
		return false
	}
	var marker connectedMarker
	return json.Unmarshal(raw, &marker) == nil && !marker.At.IsZero()
}
