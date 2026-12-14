package inventory

import (
	"strings"
	"testing"
)

func TestTheSameAccountsGiveTheSameHashInAnyOrder(t *testing.T) {
	one := Snapshot{Complete: true, Accounts: []Account{
		{ID: "0", Name: "root", Groups: []string{"root"}},
		{ID: "1000", Name: "alice", Groups: []string{"sudo", "alice", "sudo"}},
	}}
	two := Snapshot{Complete: true, Accounts: []Account{
		{ID: "1000", Name: "alice", Groups: []string{"alice", "sudo"}},
		{ID: "0", Name: "root", Groups: []string{"root"}},
	}}
	_, first, err := Encode(one)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := Encode(two)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("order changed the hash: %s %s", first, second)
	}
}

func TestASnapshotBeyondTheLimitsIsIncomplete(t *testing.T) {
	snapshot := Snapshot{Complete: true}
	for range MaxAccounts + 1 {
		snapshot.Accounts = append(snapshot.Accounts, Account{ID: "1", Name: strings.Repeat("å", 300)})
	}
	data, _, err := Encode(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"complete":false`) || !strings.Contains(string(data), "too_many_accounts") {
		t.Fatalf("not marked incomplete: %s", data[len(data)-100:])
	}
}
