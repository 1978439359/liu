package main

import "testing"

// readSource keeps source-inspection tests independent of the removed
// throughput-probe tests that originally provided this helper.
func readSource(t *testing.T, name string) string {
	t.Helper()
	return readSourceFile(t, name)
}
