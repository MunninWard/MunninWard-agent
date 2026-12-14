package identity

import (
	"errors"
	"net/http"
	"testing"

	"github.com/MunninWard/MunninWard-agent/internal/protocol"
)

func TestParseModeDefaultsToProd(t *testing.T) {
	for given, want := range map[string]string{"": ModeProd, "prod": ModeProd, " DEV ": ModeDev} {
		got, err := ParseMode(given)
		if err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v; want %q", given, got, err, want)
		}
	}
	if _, err := ParseMode("test"); err == nil {
		t.Error("ParseMode accepted an unknown mode")
	}
}

func TestOnlyDevModeAllowsUnencryptedAddresses(t *testing.T) {
	for _, address := range []string{"ws://agent.example.com", "http://agent.example.com", "agent.example.com", "://"} {
		if err := CheckURL(ModeProd, address); !errors.Is(err, ErrInsecureURL) {
			t.Errorf("prod accepted %q: %v", address, err)
		}
		if err := CheckURL("", address); !errors.Is(err, ErrInsecureURL) {
			t.Errorf("an empty mode accepted %q: %v", address, err)
		}
		if err := CheckURL(ModeDev, address); err != nil {
			t.Errorf("dev refused %q: %v", address, err)
		}
	}
	for _, address := range []string{"wss://agent.example.com/v1/connect", "HTTPS://agent.example.com"} {
		if err := CheckURL(ModeProd, address); err != nil {
			t.Errorf("prod refused %q: %v", address, err)
		}
	}
}

func TestProdRefusesARedirectToAnUnencryptedAddress(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "http://agent.example.com/v1/connect", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckRedirect(ModeProd)(request, nil); !errors.Is(err, ErrInsecureURL) {
		t.Errorf("prod followed a downgrade: %v", err)
	}
	if err := CheckRedirect(ModeDev)(request, nil); err != nil {
		t.Errorf("dev refused the redirect: %v", err)
	}
}

func TestSettleModeKeepsOlderAgentsConnecting(t *testing.T) {
	cases := []struct {
		mode, address, want string
		chosen              bool
	}{
		{"", "ws://agent.local/v1/connect", ModeDev, true},
		{"", "wss://agent.example.com/v1/connect", ModeProd, true},
		{"Dev", "ws://agent.local/v1/connect", ModeProd, true},
		{ModeProd, "ws://agent.local/v1/connect", ModeProd, false},
		{ModeDev, "ws://agent.local/v1/connect", ModeDev, false},
	}
	for _, c := range cases {
		state := State{Identity: protocol.Identity{ConnectURL: c.address}, Mode: c.mode}
		got, chosen := state.SettleMode()
		if got.Mode != c.want || chosen != c.chosen {
			t.Errorf("SettleMode(%q, %q) = %q, %v; want %q, %v", c.mode, c.address, got.Mode, chosen, c.want, c.chosen)
		}
	}
}
