package windows

import (
	"strings"
	"testing"
	"unicode/utf16"
)

func decodeUTF16(t *testing.T, raw []byte) string {
	t.Helper()
	if len(raw) < 2 || raw[0] != 0xFF || raw[1] != 0xFE {
		t.Fatal("the task file does not start with a UTF-16 byte order mark")
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 2; i+1 < len(raw); i += 2 {
		units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	return string(utf16.Decode(units))
}

func TestTheGuardTaskRunsAsSystemEveryMinuteAlsoOnBattery(t *testing.T) {
	text := decodeUTF16(t, GuardTaskXML(`C:\Program Files\MuninnWard\muninnward-agent.exe`))
	for _, want := range []string{
		`<UserId>S-1-5-18</UserId>`,
		`<Interval>PT1M</Interval>`,
		`<BootTrigger>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
		`<Command>C:\Program Files\MuninnWard\muninnward-agent.exe</Command>`,
		`<Arguments>guard</Arguments>`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the guard task lacks %q", want)
		}
	}
}

func TestAPathWithMarkupIsEscapedInTheTask(t *testing.T) {
	text := decodeUTF16(t, GuardTaskXML(`C:\a&b\<x>.exe`))
	if !strings.Contains(text, `<Command>C:\a&amp;b\&lt;x&gt;.exe</Command>`) {
		t.Errorf("the path is not escaped:\n%s", text)
	}
}

func TestATaskIsEnabledUnlessItSaysItIsNot(t *testing.T) {
	if !taskEnabled([]byte("<Task><Settings><Enabled>true</Enabled></Settings></Task>")) {
		t.Error("an enabled task was read as disabled")
	}
	if taskEnabled([]byte("<Task><Settings><Enabled>false</Enabled></Settings></Task>")) {
		t.Error("a disabled task was read as enabled")
	}
	// schtasks writes UTF-16 to a pipe on some versions.
	utf16Disabled := []byte{'<', 0, 'E', 0, 'n', 0, 'a', 0, 'b', 0, 'l', 0, 'e', 0, 'd', 0, '>', 0, 'f', 0, 'a', 0, 'l', 0, 's', 0, 'e', 0, '<', 0, '/', 0, 'E', 0, 'n', 0, 'a', 0, 'b', 0, 'l', 0, 'e', 0, 'd', 0, '>', 0}
	if taskEnabled(utf16Disabled) {
		t.Error("a disabled task in UTF-16 was read as enabled")
	}
}
