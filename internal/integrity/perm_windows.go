//go:build windows

package integrity

// commonProblems has nothing to check by Unix file modes. The Windows platform checks the access
// control list of the state directory in its own probe (windows.Probe).
func commonProblems(binary, stateDir string) ([]Problem, error) { return nil, nil }
