//go:build windows

package response

func isWindows() bool { return true }

// checkPolicyFile: the state directory carries an access list that only SYSTEM and the
// administrators can change (set at install), so the file inherits it.
func checkPolicyFile(string) error { return nil }
