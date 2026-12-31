package main

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
)

// Set through -ldflags "-X main.version=" from the git tag.
var version = "dev"

// windowsGUIBuild is "1" only in the -H windowsgui build (pack.ps1 injects
// it). The UAC proxy helper may only run from that build.
var windowsGUIBuild = "0"

// buildStamp is the packaging time, injected by pack.ps1.
var buildStamp = ""

func runVersionCmd(context.Context, options) error {
	fmt.Println(resolveVersion())
	return nil
}

func versionWithBuild() string {
	v := shortVersion()
	if buildStamp == "" {
		return v
	}
	return v + " · " + buildStamp
}

func resolveVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}
