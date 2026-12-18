//go:build linux

package linux

// sysTool is the full path of a system program, looked for only where the administrator's tools are kept. The agent
// is run by root, and by the install command from root's shell: a program found through the search path could be one
// that someone with a weaker account put there. A program that is not found keeps its name, and the call fails as before.
func sysTool(name string) string {
	if path, ok := tool(name); ok {
		return path
	}
	return name
}
