package scan

// capFor fits a connection budget under an open-file limit, keeping some descriptors free.
func capFor(wanted int, limit uint64) int {
	const spare = 64
	if limit > 1<<30 {
		return wanted
	}
	room := int(limit) / 2
	if limit > 2*spare {
		room = int(limit) - spare
	}
	return max(1, min(wanted, room))
}
