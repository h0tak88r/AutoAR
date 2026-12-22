package main

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestValidSerial(t *testing.T) {
	for _, ok := range []string{"emulator-5554", "192.168.1.50:5555", "R58M123ABC"} {
		if !validSerial(ok) {
			t.Errorf("validSerial(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "emulator 5554", "dev;1", "dev\n"} {
		if validSerial(bad) {
			t.Errorf("validSerial(%q) = true", bad)
		}
	}
}

func TestIsInfoCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"version"}, {"--version"}, {"help"}, {"-h"}, {"--help"}} {
		if !isInfoCommand(args) {
			t.Errorf("isInfoCommand(%v) = false", args)
		}
	}
	for _, args := range [][]string{{"devices"}, {"shell"}, {"-s", "dev-1", "shell"}} {
		if isInfoCommand(args) {
			t.Errorf("isInfoCommand(%v) = true", args)
		}
	}
}

func TestSetEnv(t *testing.T) {
	env := []string{"HOME=/home/exec", "ADB_SERVER_SOCKET=tcp:old:1", "PATH=/usr/bin"}
	env = setEnv(env, "ADB_SERVER_SOCKET", "tcp:127.0.0.1:5037")
	count := 0
	for _, kv := range env {
		if kv == "ADB_SERVER_SOCKET=tcp:127.0.0.1:5037" {
			count++
		}
		if kv == "ADB_SERVER_SOCKET=tcp:old:1" {
			t.Fatal("old ADB_SERVER_SOCKET kept")
		}
	}
	if count != 1 {
		t.Fatalf("ADB_SERVER_SOCKET entries = %d in %v", count, env)
	}
	env = setEnv(env, "ARTEX_ADB_SERIAL", "dev-1")
	found := false
	for _, kv := range env {
		if kv == "ARTEX_ADB_SERIAL=dev-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing appended var: %v", env)
	}
}

func TestRealADBEnvSetsAndroidSerial(t *testing.T) {
	base := []string{"HOME=/home/exec", "ANDROID_SERIAL=wrong-device"}
	got := realADBEnv(base, true, "emulator-5554")
	var socketVal, serialVal string
	serialCount := 0
	for _, kv := range got {
		if v, ok := strings.CutPrefix(kv, "ADB_SERVER_SOCKET="); ok {
			socketVal = v
		}
		if v, ok := strings.CutPrefix(kv, "ANDROID_SERIAL="); ok {
			serialVal = v
			serialCount++
		}
	}
	if socketVal != "tcp:"+brokerListen {
		t.Fatalf("ADB_SERVER_SOCKET = %q, want %q", socketVal, "tcp:"+brokerListen)
	}
	if serialVal != "emulator-5554" || serialCount != 1 {
		t.Fatalf("ANDROID_SERIAL = %q (count=%d), want emulator-5554 (count=1)", serialVal, serialCount)
	}

	noBroker := realADBEnv([]string{"HOME=/home/exec"}, false, "emulator-5554")
	for _, kv := range noBroker {
		if strings.HasPrefix(kv, "ADB_SERVER_SOCKET=") || strings.HasPrefix(kv, "ANDROID_SERIAL=") {
			t.Fatalf("unexpected broker env when withBroker=false: %v", noBroker)
		}
	}
}

func TestWaitForBrokerHandlesConcurrentStartRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	defer ln.Close()

	// Simulate losing the cold-start bind race while another broker is listening.
	exited := make(chan error, 1)
	exited <- errors.New("exit status 1")
	if err := waitForBroker(addr, exited, time.Second, ""); err != nil {
		t.Fatalf("waitForBroker failed despite active listener: %v", err)
	}

	// When nothing is listening, an early broker exit must still fail.
	_ = ln.Close()
	exited2 := make(chan error, 1)
	exited2 <- errors.New("exit status 1")
	if err := waitForBroker(addr, exited2, time.Second, ""); err == nil {
		t.Fatal("waitForBroker succeeded with dead broker and no listener")
	}
}
