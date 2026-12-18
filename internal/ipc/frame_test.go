package ipc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestAMessageSurvivesTheWire(t *testing.T) {
	var wire bytes.Buffer
	if err := Write(&wire, KindFrame, 7, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	kind, gen, body, err := Read(&wire)
	if err != nil || kind != KindFrame || gen != 7 || string(body) != `{"v":1}` {
		t.Fatalf("got %v %d %q %v", kind, gen, body, err)
	}
}

func TestTheLengthIsCheckedBeforeAnythingIsAllocated(t *testing.T) {
	var header [headerSize]byte
	header[0] = byte(KindFrame)
	binary.BigEndian.PutUint32(header[5:], 0xFFFFFFFF)
	// Only the header is there: a reader that trusted the length would try to allocate 4 GiB or wait for more.
	if _, _, _, err := Read(bytes.NewReader(header[:])); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a lying length is accepted: %v", err)
	}
	if err := Write(&bytes.Buffer{}, KindFrame, 1, make([]byte, MaxBody+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a body that is too large is written: %v", err)
	}
}

func TestAnUnknownKindIsRefusedOnBothSides(t *testing.T) {
	if err := Write(&bytes.Buffer{}, Kind(99), 1, nil); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("an unknown kind is written: %v", err)
	}
	if _, _, _, err := Read(bytes.NewReader([]byte{99, 0, 0, 0, 0, 0, 0, 0, 0})); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("an unknown kind is read: %v", err)
	}
}

func TestATruncatedMessageIsAnError(t *testing.T) {
	var wire bytes.Buffer
	_ = Write(&wire, KindFrame, 1, []byte("0123456789"))
	if _, _, _, err := Read(bytes.NewReader(wire.Bytes()[:wire.Len()-3])); err == nil {
		t.Fatal("a truncated message is accepted")
	}
}

func TestABodyWithAnUnknownFieldIsRefused(t *testing.T) {
	var hello Hello
	if err := Decode([]byte(`{"role":"relay","version":"0.5.10","admin":true}`), &hello); err == nil {
		t.Fatal("an unknown field is accepted")
	}
	if err := Decode([]byte(`{"role":"relay","version":"0.5.10"}`), &hello); err != nil || hello.Role != "relay" {
		t.Fatalf("a good body is refused: %v", err)
	}
	if err := Decode([]byte(strings.Repeat("[", 100000)), &hello); err == nil {
		t.Fatal("garbage is accepted")
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0, 1, 0, 0, 0, 2, '{', '}'})
	f.Add([]byte{2, 255, 255, 255, 255, 255, 255, 255, 255})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		kind, _, body, err := Read(bytes.NewReader(data))
		if err == nil && (!kind.valid() || len(body) > MaxBody) {
			t.Fatalf("accepted %v with %d bytes", kind, len(body))
		}
	})
}
