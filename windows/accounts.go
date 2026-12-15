//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	syswindows "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/MunninWard/MunninWard-agent/internal/inventory"
)

var (
	netapi32                    = syswindows.NewLazySystemDLL("netapi32.dll")
	procNetUserEnum             = netapi32.NewProc("NetUserEnum")
	procNetLocalGroupEnum       = netapi32.NewProc("NetLocalGroupEnum")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetAPIBufferFree        = netapi32.NewProc("NetApiBufferFree")

	advapi32                      = syswindows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy             = advapi32.NewProc("LsaOpenPolicy")
	procLsaEnumerateAccountRights = advapi32.NewProc("LsaEnumerateAccountRights")
	procLsaFreeMemory             = advapi32.NewProc("LsaFreeMemory")
	procLsaClose                  = advapi32.NewProc("LsaClose")
	procLsaNtStatusToWinError     = advapi32.NewProc("LsaNtStatusToWinError")
)

const (
	filterNormalAccount = 0x0002
	maxPreferredLength  = 0xFFFFFFFF
	errorMoreData       = 234
	policyLookupNames   = 0x00000800
	profileList         = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`
)

// userInfo1 and the structures below mirror the Windows network management API.
type userInfo1 struct {
	name        *uint16
	password    *uint16
	passwordAge uint32
	priv        uint32
	homeDir     *uint16
	comment     *uint16
	flags       uint32
	scriptPath  *uint16
}

type localGroupInfo0 struct {
	name *uint16
}

type localGroupMembersInfo2 struct {
	sid           *syswindows.SID
	sidUsage      uint32
	domainAndName *uint16
}

// netEntries calls one of the Net*Enum functions until it has no more data. call returns the
// function's result for one round; each gives every entry of the buffer to the caller.
func netEntries[T any](name string, call func(buffer **byte, read, total *uint32) uintptr, each func(entry *T)) error {
	for {
		var buffer *byte
		var read, total uint32
		status := call(&buffer, &read, &total)
		if status != 0 && status != errorMoreData {
			return fmt.Errorf("%s: %w", name, syscall.Errno(status))
		}
		if buffer != nil {
			// The buffer is owned by Windows until NetApiBufferFree: copy out before freeing.
			entries := unsafe.Slice((*T)(unsafe.Pointer(buffer)), read)
			for i := range entries {
				each(&entries[i])
			}
			_, _, _ = procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buffer)))
		}
		if status == 0 {
			return nil
		}
		if read == 0 {
			return errors.New(name + ": no progress")
		}
	}
}

func lookupSID(name string) (string, error) {
	sid, _, _, err := syswindows.LookupSID("", name)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

func localUsers(computer string, snapshot *inventory.Snapshot) ([]localUser, error) {
	var users []localUser
	var resume uint32
	var lookupFailed bool
	err := netEntries("NetUserEnum",
		func(buffer **byte, read, total *uint32) uintptr {
			status, _, _ := procNetUserEnum.Call(0, 1, filterNormalAccount, uintptr(unsafe.Pointer(buffer)),
				maxPreferredLength, uintptr(unsafe.Pointer(read)), uintptr(unsafe.Pointer(total)), uintptr(unsafe.Pointer(&resume)))
			return status
		},
		func(entry *userInfo1) {
			name := syswindows.UTF16PtrToString(entry.name)
			// With the computer name, a domain account of the same name is not picked.
			sid, err := lookupSID(computer + `\` + name)
			if err != nil {
				lookupFailed = true
				return
			}
			users = append(users, localUser{name: name, sid: sid, home: syswindows.UTF16PtrToString(entry.homeDir), flags: entry.flags})
		})
	if lookupFailed {
		snapshot.Incomplete("user_sid_unreadable")
	}
	return users, err
}

func groupMembers(group string) ([]groupMember, error) {
	namePtr, err := syswindows.UTF16PtrFromString(group)
	if err != nil {
		return nil, err
	}
	var members []groupMember
	var resume uintptr
	err = netEntries("NetLocalGroupGetMembers",
		func(buffer **byte, read, total *uint32) uintptr {
			status, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(namePtr)), 2, uintptr(unsafe.Pointer(buffer)),
				maxPreferredLength, uintptr(unsafe.Pointer(read)), uintptr(unsafe.Pointer(total)), uintptr(unsafe.Pointer(&resume)))
			return status
		},
		func(entry *localGroupMembersInfo2) {
			if entry.sid == nil {
				return
			}
			members = append(members, groupMember{sid: entry.sid.String(), name: syswindows.UTF16PtrToString(entry.domainAndName)})
		})
	return members, err
}

func localGroups(snapshot *inventory.Snapshot) ([]localGroup, error) {
	var names []string
	var resume uintptr
	err := netEntries("NetLocalGroupEnum",
		func(buffer **byte, read, total *uint32) uintptr {
			status, _, _ := procNetLocalGroupEnum.Call(0, 0, uintptr(unsafe.Pointer(buffer)),
				maxPreferredLength, uintptr(unsafe.Pointer(read)), uintptr(unsafe.Pointer(total)), uintptr(unsafe.Pointer(&resume)))
			return status
		},
		func(entry *localGroupInfo0) {
			names = append(names, syswindows.UTF16PtrToString(entry.name))
		})
	if err != nil {
		return nil, err
	}
	groups := make([]localGroup, 0, len(names))
	for _, name := range names {
		sid, err := lookupSID(name)
		if err != nil {
			snapshot.Incomplete("group_sid_unreadable")
		}
		members, err := groupMembers(name)
		if err != nil {
			snapshot.Incomplete("group_members_unreadable")
		}
		groups = append(groups, localGroup{name: name, sid: sid, members: members})
	}
	return groups, nil
}

type lsaObjectAttributes struct {
	length             uint32
	rootDirectory      uintptr
	objectName         uintptr
	attributes         uint32
	securityDescriptor uintptr
	securityQOS        uintptr
}

func lsaError(name string, status uintptr) error {
	code, _, _ := procLsaNtStatusToWinError.Call(status)
	return fmt.Errorf("%s: %w", name, syscall.Errno(code))
}

// accountRights returns a function that lists the rights assigned to a SID, and one that closes
// the policy it reads them from.
func accountRights() (func(sid string) ([]string, error), func(), error) {
	attributes := lsaObjectAttributes{}
	attributes.length = uint32(unsafe.Sizeof(attributes))
	var policy uintptr
	status, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attributes)), policyLookupNames,
		uintptr(unsafe.Pointer(&policy)))
	if status != 0 {
		return nil, nil, lsaError("LsaOpenPolicy", status)
	}
	cache := map[string][]string{}
	rights := func(text string) ([]string, error) {
		if found, ok := cache[text]; ok {
			return found, nil
		}
		sid, err := syswindows.StringToSid(text)
		if err != nil {
			return nil, fmt.Errorf("read a SID: %w", err)
		}
		var list *syswindows.NTUnicodeString
		var count uint32
		status, _, _ := procLsaEnumerateAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)),
			uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&count)))
		out := []string{}
		if status != 0 {
			code, _, _ := procLsaNtStatusToWinError.Call(status)
			// A SID without any assigned right has no entry at all.
			if syscall.Errno(code) != syswindows.ERROR_FILE_NOT_FOUND {
				return nil, lsaError("LsaEnumerateAccountRights", status)
			}
		} else if list != nil {
			for _, entry := range unsafe.Slice(list, count) {
				out = append(out, entry.String())
			}
			_, _, _ = procLsaFreeMemory.Call(uintptr(unsafe.Pointer(list)))
		}
		cache[text] = out
		return out, nil
	}
	return rights, func() { _, _, _ = procLsaClose.Call(policy) }, nil
}

// profileKeys reads the authorized_keys in an account's profile folder; an account that has never
// signed in has none.
func profileKeys(sid string) ([]string, bool) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, profileList+sid, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return []string{}, true
	}
	if err != nil {
		return nil, false
	}
	defer func() { _ = key.Close() }()
	folder, _, err := key.GetStringValue("ProfileImagePath")
	if err != nil {
		return nil, false
	}
	if expanded, err := registry.ExpandString(folder); err == nil {
		folder = expanded
	}
	return inventory.ReadKeys(filepath.Join(folder, ".ssh", "authorized_keys"))
}

func administratorKeys() ([]string, bool) {
	data := os.Getenv("ProgramData")
	if data == "" {
		data = `C:\ProgramData`
	}
	return inventory.ReadKeys(filepath.Join(data, "ssh", "administrators_authorized_keys"))
}

// Accounts lists the local users, and the members of the local groups (which decide who is an
// administrator).
func (p *Platform) Accounts(context.Context) (inventory.Snapshot, error) {
	computer, err := syswindows.ComputerName()
	if err != nil {
		return inventory.Snapshot{}, fmt.Errorf("read the computer name: %w", err)
	}
	collected := inventory.Snapshot{Complete: true}
	users, err := localUsers(computer, &collected)
	if err != nil {
		return inventory.Snapshot{}, fmt.Errorf("list local users: %w", err)
	}
	groups, err := localGroups(&collected)
	if err != nil {
		collected.Incomplete("groups_unreadable")
	}
	snapshot := buildAccounts(users, groups)
	sources := rightsSources{keys: profileKeys, adminKeys: administratorKeys}
	rights, closePolicy, rightsErr := accountRights()
	if rightsErr == nil {
		defer closePolicy()
		sources.rights = rights
	} else {
		sources.rights = func(string) ([]string, error) { return nil, rightsErr }
	}
	// Without all group members, rights that come through a group would seem to be gone.
	groupsKnown := !slices.ContainsFunc(collected.Problems, func(problem string) bool {
		return strings.HasPrefix(problem, "group")
	})
	addRights(&snapshot, groups, groupsKnown, sources)
	if sessions, err := loggedOnSessions(); err != nil {
		snapshot.Note("sessions_unreadable")
	} else {
		snapshot.Sessions = sessions
	}
	for _, problem := range collected.Problems {
		snapshot.Incomplete(problem)
	}
	return snapshot, nil
}
