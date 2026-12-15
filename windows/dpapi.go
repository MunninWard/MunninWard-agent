//go:build windows

package windows

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/internal/identity"
)

const (
	cryptProtectUIForbidden = 0x1
	// The machine scope: the install command runs as an administrator and the service as SYSTEM,
	// and both must be able to read the key. The state directory's access list keeps other
	// accounts from the file; what the encryption adds is that a copy of the file is useless.
	cryptProtectLocalMachine = 0x4
)

// dpapiEntropy ties the encrypted key to this use of DPAPI. It is not a secret.
var dpapiEntropy = []byte("muninnward-agent-key-v1")

type dpapi struct{}

// KeyProtector encrypts the agent's key with the Windows Data Protection API (machine scope).
func (p *Platform) KeyProtector() identity.Protector { return dpapi{} }

func blobOf(data []byte) windows.DataBlob {
	if len(data) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
}

func (dpapi) Protect(plain []byte) ([]byte, error) {
	in, entropy := blobOf(plain), blobOf(dpapiEntropy)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &entropy, 0, nil, cryptProtectUIForbidden|cryptProtectLocalMachine, &out); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	return takeBlob(out)
}

func (dpapi) Unprotect(sealed []byte) ([]byte, error) {
	in, entropy := blobOf(sealed), blobOf(dpapiEntropy)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, cryptProtectUIForbidden, &out); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	return takeBlob(out)
}

// takeBlob copies what Windows allocated and frees it.
func takeBlob(blob windows.DataBlob) ([]byte, error) {
	if blob.Data == nil {
		return nil, errors.New("the Data Protection API returned nothing")
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data))) }()
	return append([]byte(nil), unsafe.Slice(blob.Data, blob.Size)...), nil
}
