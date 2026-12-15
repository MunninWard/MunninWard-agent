package windows

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
)

// eventRecord is the part of an Event Log record (EvtRender as XML) the agent reports.
type eventRecord struct {
	Provider string
	EventID  int
	Level    int
	Keywords uint64
	Time     time.Time
	Channel  string
	Computer string
	Data     []string
	// Winlog holds the named values the platform reads (winlogFields).
	Winlog map[string]string
}

// winlogFields are the only event data values sent as fields. Other values stay in the message text.
var winlogFields = map[string]bool{
	"TargetUserName": true, "TargetDomainName": true, "MemberSid": true, "IpAddress": true,
	"IpPort": true, "LogonType": true, "Status": true, "SubStatus": true, "ServiceName": true,
	// Remote desktop reconnects (4778, 4779) name the account and the client as these.
	"AccountName": true, "ClientAddress": true,
	// Who acted, and the server an explicit logon is for; the first only in subjectEvents.
	"SubjectUserName": true, "TargetServerName": true,
}

// subjectEvents are the events whose SubjectUserName (the account that did it) is sent: explicit
// credentials, and changes to accounts and groups. In the others the subject is the system itself.
var subjectEvents = map[int]bool{
	4648: true, 4720: true, 4722: true, 4724: true, 4725: true, 4726: true, 4728: true, 4729: true,
	4732: true, 4733: true, 4738: true, 4756: true, 4757: true,
}

const maxWinlogValue = 256

type eventXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		Keywords    string `xml:"Keywords"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"UserData"`
}

func parseEventXML(text string) (eventRecord, error) {
	var parsed eventXML
	if err := xml.Unmarshal([]byte(text), &parsed); err != nil {
		return eventRecord{}, fmt.Errorf("decode event: %w", err)
	}
	record := eventRecord{
		Provider: parsed.System.Provider.Name,
		Channel:  parsed.System.Channel,
		Computer: parsed.System.Computer,
	}
	record.EventID, _ = strconv.Atoi(strings.TrimSpace(parsed.System.EventID))
	record.Level, _ = strconv.Atoi(strings.TrimSpace(parsed.System.Level))
	if keywords := strings.TrimPrefix(strings.TrimSpace(parsed.System.Keywords), "0x"); keywords != "" {
		record.Keywords, _ = strconv.ParseUint(keywords, 16, 64)
	}
	if at, err := time.Parse(time.RFC3339Nano, parsed.System.TimeCreated.SystemTime); err == nil {
		record.Time = at.UTC()
	} else {
		record.Time = time.Now().UTC()
	}
	for _, data := range parsed.EventData.Data {
		value := strings.TrimSpace(data.Value)
		if value == "" {
			continue
		}
		record.keep(data.Name, value)
		if data.Name != "" {
			value = data.Name + "=" + value
		}
		record.Data = append(record.Data, value)
	}
	return record, nil
}

// keep remembers a value the platform reads; "-" is how Windows writes "none".
func (r *eventRecord) keep(name, value string) {
	defer logging.Recover("windows event data")
	if !winlogFields[name] || value == "-" || len(value) > maxWinlogValue {
		return
	}
	if name == "SubjectUserName" && !subjectEvents[r.EventID] {
		return
	}
	if r.Winlog == nil {
		r.Winlog = map[string]string{}
	}
	r.Winlog[name] = value
}

// routineLogon reports the logons and logoffs every Windows machine makes all the time: services,
// the system itself, computer accounts and the window manager's accounts. An explicit-credentials
// logon (4648) by a computer account is the same kind of noise.
func (r eventRecord) routineLogon() (routine bool) {
	defer logging.Recover("windows routine logon")
	if r.Channel != "Security" {
		return false
	}
	if r.EventID == 4648 {
		return strings.HasSuffix(r.Winlog["SubjectUserName"], "$")
	}
	if r.EventID != 4624 && r.EventID != 4634 {
		return false
	}
	switch r.Winlog["LogonType"] {
	case "0", "5":
		return true
	}
	switch r.Winlog["TargetDomainName"] {
	case "Window Manager", "Font Driver Host":
		return true
	}
	return strings.HasSuffix(r.Winlog["TargetUserName"], "$")
}

const (
	keywordAuditFailure = 0x10000000000000
	keywordAuditSuccess = 0x20000000000000
)

// severity maps Event Log levels (1 critical .. 5 verbose; 0 = always/audit) to platform
// severities. Security audit failures (failed logons, ...) count as warnings.
func (r eventRecord) severity() string {
	switch {
	case r.Keywords&keywordAuditFailure != 0:
		return "warning"
	case r.Level == 1:
		return "critical"
	case r.Level == 2:
		return "error"
	case r.Level == 3:
		return "warning"
	case r.Level == 5:
		return "debug"
	default:
		return "info"
	}
}

// fallbackMessage is used when the provider's message text is not available.
func (r eventRecord) fallbackMessage() string {
	message := fmt.Sprintf("%s event %d", r.Provider, r.EventID)
	if len(r.Data) > 0 {
		message += ": " + strings.Join(r.Data, "; ")
	}
	return message
}

// eventQuery selects the levels worth reading for a minimum severity (an XPath filter, so
// skipped events are never rendered). The Security log has no levels for audits: above info only
// audit failures are read there.
func eventQuery(channel, minSeverity string) string {
	if strings.EqualFold(channel, "Security") {
		switch minSeverity {
		case "debug", "info", "notice":
			return "*"
		default:
			return fmt.Sprintf("*[System[band(Keywords,%d)]]", uint64(keywordAuditFailure))
		}
	}
	switch minSeverity {
	case "critical":
		return "*[System[(Level=1)]]"
	case "error":
		return "*[System[(Level=1 or Level=2)]]"
	case "warning":
		return "*[System[(Level=1 or Level=2 or Level=3)]]"
	case "notice", "info":
		return "*[System[(Level=0 or Level=1 or Level=2 or Level=3 or Level=4)]]"
	default:
		return "*"
	}
}
