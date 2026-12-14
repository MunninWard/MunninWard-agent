package inventory

// ConfigFiles reads a machine's configuration files, so that the parsers can be tested without them.
type ConfigFiles struct {
	// Read returns the content of the file at an absolute path.
	Read func(path string) ([]byte, error)
	// List returns the names of the files in a directory.
	List func(dir string) ([]string, error)
}
