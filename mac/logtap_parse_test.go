package mac

import (
	"strings"
	"testing"
	"time"
)

func TestLogTapRequestsAreChecked(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	good := []logTapRequest{
		{Op: "stream", MinSeverity: "warning"},
		{Op: "stream", Predicate: `subsystem == "com.apple.sshd"`, MinSeverity: "info"},
		{Op: "show", MinSeverity: "debug", Start: now.Add(-time.Hour).Format(time.RFC3339Nano)},
	}
	for _, request := range good {
		args, err := request.args(now)
		if err != nil || len(args) == 0 {
			t.Errorf("%+v was refused: %v", request, err)
		}
	}
	bad := map[string]logTapRequest{
		"another command":    {Op: "collect"},
		"no op":              {},
		"unknown severity":   {Op: "stream", MinSeverity: "--style=x"},
		"control character":  {Op: "stream", Predicate: "a\nb"},
		"nul":                {Op: "stream", Predicate: "a\x00b"},
		"too long":           {Op: "stream", Predicate: strings.Repeat("a", logTapMaxPredicate+1)},
		"stream with start":  {Op: "stream", Start: now.Format(time.RFC3339Nano)},
		"show without start": {Op: "show"},
		"show in the future": {Op: "show", Start: now.Add(time.Hour).Format(time.RFC3339Nano)},
		"show far back":      {Op: "show", Start: now.Add(-72 * time.Hour).Format(time.RFC3339Nano)},
		"show bad start":     {Op: "show", Start: "yesterday"},
	}
	for name, request := range bad {
		if _, err := request.args(now); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestAPredicateStaysOneArgument(t *testing.T) {
	args, err := logTapRequest{Op: "stream", Predicate: `x == "1" --info --debug; rm -rf /`, MinSeverity: "info"}.args(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i, argument := range args {
		if argument == "--predicate" && i+1 < len(args) && !strings.Contains(args[i+1], "rm -rf") {
			t.Fatalf("the predicate was changed: %q", args[i+1])
		}
	}
	count := 0
	for _, argument := range args {
		if argument == "--predicate" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("the predicate must be one argument, got %v", args)
	}
}
