package exposure

// CollectLinux lists the listening ports from /proc and the installed packages under root.
func CollectLinux(root string) Snapshot {
	snapshot := New()
	listeners, problems := CollectPortsProc(root)
	for _, problem := range problems {
		snapshot.Note(problem)
	}
	for _, entry := range PortEntries(listeners) {
		snapshot.Add(entry)
	}
	collectLinuxPackages(root, &snapshot)
	return snapshot
}
