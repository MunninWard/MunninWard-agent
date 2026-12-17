package windows

import (
	"bytes"
	"encoding/xml"
	"strings"
	"unicode/utf16"
)

// GuardTaskName is the scheduled task that runs `muninnward-agent guard` (see package guard).
const GuardTaskName = "MuninnWard agent guard"

// GuardTaskXML renders the task: as SYSTEM, a minute after boot and then every minute, also on
// battery, hidden, and never two at once. The result is UTF-16 with a byte order mark, which is what
// schtasks /XML reads.
func GuardTaskXML(binary string) []byte {
	var escaped bytes.Buffer
	_ = xml.EscapeText(&escaped, []byte(binary))
	text := strings.Join([]string{
		`<?xml version="1.0" encoding="UTF-16"?>`,
		`<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">`,
		`  <RegistrationInfo><Description>Keeps the MuninnWard monitoring agent running.</Description></RegistrationInfo>`,
		`  <Triggers>`,
		`    <BootTrigger><Delay>PT30S</Delay><Enabled>true</Enabled></BootTrigger>`,
		`    <TimeTrigger>`,
		`      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>`,
		`      <StartBoundary>2026-01-01T00:00:00</StartBoundary>`,
		`      <Enabled>true</Enabled>`,
		`    </TimeTrigger>`,
		`  </Triggers>`,
		`  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>`,
		`  <Settings>`,
		`    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
		`    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`    <AllowHardTerminate>true</AllowHardTerminate>`,
		`    <StartWhenAvailable>true</StartWhenAvailable>`,
		`    <AllowStartOnDemand>true</AllowStartOnDemand>`,
		`    <Enabled>true</Enabled>`,
		`    <Hidden>true</Hidden>`,
		`    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>`,
		`    <Priority>7</Priority>`,
		`  </Settings>`,
		`  <Actions Context="Author"><Exec><Command>` + escaped.String() + `</Command><Arguments>guard</Arguments></Exec></Actions>`,
		`</Task>`,
		``,
	}, "\r\n")
	units := utf16.Encode([]rune(text))
	out := make([]byte, 0, 2+2*len(units))
	out = append(out, 0xFF, 0xFE)
	for _, unit := range units {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

// taskEnabled reads `schtasks /Query /XML` (UTF-8 or UTF-16): the task runs unless it, or its
// settings, say they are disabled.
func taskEnabled(output []byte) bool {
	text := string(bytes.ReplaceAll(output, []byte{0}, nil))
	return !strings.Contains(text, "<Enabled>false</Enabled>")
}
