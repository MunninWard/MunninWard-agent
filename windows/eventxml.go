package windows

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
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
}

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
		if data.Name != "" {
			value = data.Name + "=" + value
		}
		record.Data = append(record.Data, value)
	}
	return record, nil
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
