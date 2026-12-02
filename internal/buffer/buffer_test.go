package buffer

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func item(i int) json.RawMessage { return json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)) }

func TestPushPeekAckSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	b, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if _, err := b.Push(item(i)); err != nil {
			t.Fatal(err)
		}
	}
	records, _ := b.Peek(3)
	if len(records) != 3 || records[0].Seq != 1 || records[2].Seq != 3 {
		t.Fatalf("peek: %+v", records)
	}
	if err := b.Ack(3); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Pending() != 2 {
		t.Fatalf("pending after reopen = %d", reopened.Pending())
	}
	records, _ = reopened.Peek(10)
	if len(records) != 2 || records[0].Seq != 4 || string(records[1].Data) != `{"n":5}` {
		t.Fatalf("after reopen: %+v", records)
	}
	seq, _ := reopened.Push(item(6))
	if seq != 6 {
		t.Fatalf("sequence continued at %d", seq)
	}
}

func TestOldestRecordsAreDroppedWhenFull(t *testing.T) {
	b, err := Open(t.TempDir(), 64*1024) // segments of 64 KiB minimum
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"pad":%q}`, strings.Repeat("x", 900)))
	for i := 0; i < 400; i++ { // ~370 KiB into a 64 KiB buffer
		if _, err := b.Push(payload); err != nil {
			t.Fatal(err)
		}
	}
	if b.Dropped() == 0 {
		t.Fatal("expected dropped records")
	}
	records, _ := b.Peek(1000)
	if len(records) == 0 || records[len(records)-1].Seq != 400 {
		t.Fatalf("newest record missing: %d records", len(records))
	}
	if uint64(len(records))+b.Dropped() != 400 {
		t.Fatalf("records %d + dropped %d != 400", len(records), b.Dropped())
	}
}
