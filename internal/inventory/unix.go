package inventory

// UnixSources is where a Linux or macOS machine says who may do what.
type UnixSources struct {
	Files ConfigFiles
	// Sudoers and SshdConfig are the absolute paths of the two configuration files.
	Sudoers, SshdConfig string
	// GroupIDs maps group names to their IDs. nil: the groups could not be read, so rules that
	// name a group cannot be matched.
	GroupIDs map[string]string
	// Keys reads one authorized_keys file.
	Keys func(path string) (keys []string, ok bool)
}

// AddUnixRights fills in what sudo grants each account and which SSH keys may sign in as it. An
// account that sudo lets run everything as root is an administrator.
func AddUnixRights(snapshot *Snapshot, sources UnixSources) {
	var sudoers *Sudoers
	if sources.GroupIDs != nil {
		loaded, err := LoadSudoers(sources.Files, sources.Sudoers)
		if err != nil {
			snapshot.Note("sudoers_unreadable")
		}
		sudoers = loaded
	}
	keyFiles := KeyFiles(sources.Files, sources.SshdConfig)
	for i := range snapshot.Accounts {
		account := &snapshot.Accounts[i]
		if sudoers != nil {
			user := SudoUser{Name: account.Name, UID: account.ID, Groups: account.Groups, GroupIDs: map[string]string{}}
			for _, group := range account.Groups {
				if id, ok := sources.GroupIDs[group]; ok {
					user.GroupIDs[id] = group
				}
			}
			privileges, full := sudoers.For(user)
			account.Privileges, account.Admin = privileges, account.Admin || full
		}
		keys, known := []string{}, true
		for _, file := range KeyPaths(keyFiles, account.Name, account.Home) {
			found, ok := sources.Keys(file)
			known = known && ok
			keys = append(keys, found...)
		}
		if !known {
			snapshot.Note("ssh_keys_unreadable")
			keys = nil
		}
		account.SSHKeys = keys
	}
}
