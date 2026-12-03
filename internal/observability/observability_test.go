package observability

import "testing"

func TestInitCreatesLogger(t *testing.T) {
	oldLogger := Logger
	Logger = nil
	defer func() { Logger = oldLogger }()

	Init()
	if Logger == nil {
		t.Fatal("Init() should set Logger")
	}
}

func TestInitIsIdempotent(t *testing.T) {
	oldLogger := Logger
	defer func() { Logger = oldLogger }()

	Logger = nil
	Init()
	first := Logger
	Init()
	if Logger != first {
		t.Error("Init() replaced an already-initialized Logger")
	}
}
