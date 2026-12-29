package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestDrainBrowserLogSkipsDBusNoise(t *testing.T) {
	sink, _ := captureLogSink(t)

	var in strings.Builder
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			fmt.Fprintf(&in, "[20186:20215:1226/085642.341278:ERROR:dbus/bus.cc:405] Failed to connect to the bus: Could not parse server address: Unknown address type\n")
		} else {
			fmt.Fprintf(&in, "[20186:20186:1226/085642.347129:ERROR:dbus/object_proxy.cc:572] Failed to call method: org.freedesktop.DBus.NameHasOwner: object_path= /org/freedesktop/DBus\n")
		}
	}
	const realErr = "[20186:20186:1226/085642.400000:ERROR:chrome/browser/process_singleton_posix.cc:300] Failed to create profile singleton lock"
	in.WriteString(realErr + "\n")
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&in, "[20186:20186:1226/085642.500000:INFO:startup.cc:%d] startup line %d\n", i, i)
	}

	drainBrowserLog(strings.NewReader(in.String()))

	lines, _ := sink.recent(0, 0)
	if len(lines) != 20 {
		t.Fatalf("logged %d lines, want the 20-line diagnostic budget filled with real lines", len(lines))
	}
	if want := "[browser] " + realErr; lines[0].Text != want {
		t.Fatalf("first logged line = %q, want the real startup error %q", lines[0].Text, want)
	}
	if got := sinkText(sink); strings.Contains(got, "dbus/") {
		t.Fatalf("D-Bus noise reached the log sink:\n%s", got)
	}
	if strings.Contains(sinkText(sink), "startup line 24") {
		t.Fatal("line cap was not enforced")
	}
	for i, l := range lines {
		if l.Tag != "browser" {
			t.Fatalf("line %d tag = %q, want browser", i, l.Tag)
		}
	}
}

func TestIsBrowserStderrNoiseMatchesOnlyChromiumDBusSubsystem(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		"[20186:20215:1226/085642.341278:ERROR:dbus/bus.cc:405] Failed to connect to the bus: socket missing":                      true,
		"[20186:20186:1226/085642.347129:ERROR:dbus/object_proxy.cc:572] Failed to call method: org.freedesktop.DBus.NameHasOwner": true,
		"[20186:20186:1226/085642.400000:ERROR:chrome/browser/process_singleton_posix.cc:300] Failed to create lock":               false,
		`[20186:20186:1226/085642.500000:ERROR:CONSOLE(12)] "page script mentioned dbus/bus.cc"`:                                   false,
		`[20186:20186:1226/085642.500000:ERROR:CONSOLE(12)] "received :ERROR:dbus/bus.cc"`:                                         false,
		`page output received :ERROR:dbus/bus.cc`:                                                                                  false,
	}
	for line, want := range cases {
		if got := isBrowserStderrNoise(line); got != want {
			t.Errorf("isBrowserStderrNoise(%q) = %v, want %v", line, got, want)
		}
	}
}
