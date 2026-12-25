package web

// noReason: the Airlock patch no-reason-waits inserts this text if the agent gives no reason.
const noReason = "(no reason given)"

func withoutReason(s string) bool { return s == noReason }

func reasonText(s string) string {
	if withoutReason(s) {
		return noReason
	}
	return s
}
