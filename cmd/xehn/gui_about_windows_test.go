//go:build windows

package main

import "testing"

func TestAboutLayoutFitsBody(t *testing.T) {
	u := &natUI{dh: 900, m: newNatModel()}
	if aboutHeroH > u.bodyH() {
		t.Fatal("about hero does not fit")
	}
	if len(u.aboutGroups()) == 0 {
		t.Fatal("no local information group")
	}
}

func TestAboutHasOnlyLocalActions(t *testing.T) {
	u := &natUI{m: newNatModel()}
	for _, g := range u.aboutGroups() {
		for _, row := range g.rows {
			if row.ext {
				t.Fatalf("external About link remains: %q", row.label)
			}
		}
	}
}
