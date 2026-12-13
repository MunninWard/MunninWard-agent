package windows

import (
	"strings"
	"testing"
)

const serviceEvent = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='49152'>7031</EventID><Version>0</Version><Level>2</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-02T10:15:30.1234567Z'/><EventRecordID>4242</EventRecordID><Channel>System</Channel><Computer>WEB-01</Computer></System><EventData><Data Name='param1'>Print Spooler</Data><Data Name='param2'>1</Data></EventData></Event>`

const failedLogon = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><Level>0</Level><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-12-02T10:16:00.000Z'/><Channel>Security</Channel><Computer>WEB-01</Computer></System><EventData><Data Name='TargetUserName'>admin</Data></EventData></Event>`

func TestParseEventXML(t *testing.T) {
	record, err := parseEventXML(serviceEvent)
	if err != nil {
		t.Fatal(err)
	}
	if record.Provider != "Service Control Manager" || record.EventID != 7031 || record.Channel != "System" || record.Computer != "WEB-01" {
		t.Fatalf("record %+v", record)
	}
	if record.Time.Format("15:04:05") != "10:15:30" || record.severity() != "error" {
		t.Fatalf("time/severity %v %s", record.Time, record.severity())
	}
	if !strings.Contains(record.fallbackMessage(), "param1=Print Spooler") {
		t.Fatalf("fallback %q", record.fallbackMessage())
	}
}

func TestSecurityAuditFailuresAreWarnings(t *testing.T) {
	record, err := parseEventXML(failedLogon)
	if err != nil {
		t.Fatal(err)
	}
	if record.severity() != "warning" {
		t.Fatalf("failed logon severity %s", record.severity())
	}
}

func TestEventQuery(t *testing.T) {
	if q := eventQuery("System", "warning"); q != "*[System[(Level=1 or Level=2 or Level=3)]]" {
		t.Fatalf("system query %s", q)
	}
	if q := eventQuery("Security", "warning"); !strings.Contains(q, "band(Keywords,4503599627370496)") {
		t.Fatalf("security query %s", q)
	}
	if eventQuery("Application", "debug") != "*" || eventQuery("Security", "info") != "*" {
		t.Fatal("verbose queries should read everything")
	}
}

func TestNamedEventData(t *testing.T) {
	xml := strings.Replace(failedLogon, "<Data Name='TargetUserName'>admin</Data>",
		"<Data Name='TargetUserName'>admin</Data><Data Name='SubjectUserName'>bob</Data>"+
			"<Data Name='IpAddress'>203.0.113.7</Data><Data Name='IpPort'>-</Data>", 1)
	record, err := parseEventXML(xml)
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Winlog) != 2 || record.Winlog["TargetUserName"] != "admin" || record.Winlog["IpAddress"] != "203.0.113.7" {
		t.Fatalf("winlog %+v", record.Winlog)
	}
}

func TestRoutineLogons(t *testing.T) {
	logon := func(data map[string]string) eventRecord {
		return eventRecord{Channel: "Security", EventID: 4624, Winlog: data}
	}
	for name, data := range map[string]map[string]string{
		"service":        {"LogonType": "5", "TargetUserName": "SYSTEM"},
		"computer":       {"LogonType": "3", "TargetUserName": "WEB-01$"},
		"window manager": {"LogonType": "2", "TargetDomainName": "Window Manager"},
	} {
		if !logon(data).routineLogon() {
			t.Errorf("%s: not routine", name)
		}
	}
	if logon(map[string]string{"LogonType": "10", "TargetUserName": "alice"}).routineLogon() {
		t.Error("a remote desktop logon is not routine")
	}
}
