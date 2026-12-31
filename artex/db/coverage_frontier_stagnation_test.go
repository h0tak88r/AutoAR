package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestBuildFrontierSummaryStalledKeepsCompletion(t *testing.T) {
	t.Parallel()
	stamp := time.Now()
	cells := []FrontierCell{
		{Surface: "https://api.example.test/v1", RiskArea: "route_discovery", State: FrontierStateUntested, StagnationCount: 2, LastStagnationExchangeID: "1700000000-0001", LastStagnationAt: &stamp},
		{Surface: "https://api.example.test/v2", RiskArea: "route_discovery", State: FrontierStateUntested},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "web_api", []string{"route_discovery"}, cells, 10)
	if rep.OpenCount != 2 || rep.StaticOpenCount != 2 || rep.StalledCount != 1 {
		t.Fatalf("summary = %+v", rep)
	}
	stalled := false
	for _, c := range rep.TopUncovered {
		if c.Surface == "https://api.example.test/v1" {
			stalled = true
			if !c.Stalled || c.StagnationCount != 2 || c.LastStagnationExchangeID != "1700000000-0001" || c.LastStagnationAt == nil {
				t.Fatalf("stalled cell = %+v", c)
			}
			if !strings.Contains(c.String(), "[stalled]") {
				t.Fatalf("cell string = %q", c.String())
			}
		}
	}
	if !stalled {
		t.Fatalf("stalled cell missing from %+v", rep.TopUncovered)
	}
}

func TestMarkFrontierStalledPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("frontier stalled", "mark stalled without changing completion", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"route_discovery"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, _, err := as.SeedCoverageFrontier(task.ID, []frontierSurface{
		{Surface: "https://api.example.test/v1/orders"},
	}, []string{"route_discovery"}, ""); err != nil {
		t.Fatal(err)
	}
	before, err := as.CoverageFrontierSummary(task.ID, 10)
	if err != nil || before.OpenCount != 1 || before.TotalCount != 1 {
		t.Fatalf("before = %+v err=%v", before, err)
	}
	n, err := as.MarkFrontierStalled(context.Background(), task.ID, "api.example.test:8443", "/v1/orders", "1700000000-0001")
	if err != nil || n != 1 {
		t.Fatalf("MarkFrontierStalled = %d, %v", n, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OpenCount != 1 || rep.StaticOpenCount != 1 || rep.StalledCount != 1 || len(rep.TopUncovered) != 1 {
		t.Fatalf("after = %+v", rep)
	}
	c := rep.TopUncovered[0]
	if c.State != FrontierStateUntested || !c.Stalled || c.StagnationCount != 1 ||
		c.LastStagnationExchangeID != "1700000000-0001" || c.LastStagnationAt == nil {
		t.Fatalf("marked cell = %+v", c)
	}
	if _, err := as.MarkFrontierStalled(context.Background(), task.ID, "api.example.test", "/v1/orders", "1700000000-0002"); err != nil {
		t.Fatal(err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 10)
	if err != nil || rep.TopUncovered[0].StagnationCount != 2 || rep.TopUncovered[0].LastStagnationExchangeID != "1700000000-0002" {
		t.Fatalf("second mark = %+v err=%v", rep.TopUncovered, err)
	}
}

func TestFrontierCellMatchesStallByHostAndPath(t *testing.T) {
	t.Parallel()
	host := "api.example.test:8443"
	hostOnly := "api.example.test"
	if !frontierCellMatchesStall("https://api.example.test/", host, hostOnly, "/") {
		t.Fatal("root URL cell on the matching host did not match")
	}
	if frontierCellMatchesStall("https://other.example.test/admin", host, hostOnly, "/") {
		t.Fatal("root-path warning matched a different host")
	}
	if frontierCellMatchesStall("https://api.example.test/admin", host, hostOnly, "/") {
		t.Fatal("root-path warning matched a different path")
	}
	if !frontierCellMatchesStall("api.example.test", host, hostOnly, "") {
		t.Fatal("host-level cell did not match")
	}
	if frontierCellMatchesStall("other.example.test", host, hostOnly, "") {
		t.Fatal("host-level cell matched a different host")
	}
	if !frontierCellMatchesStall("https://api.example.test/files/a%20b", host, hostOnly, "/files/a%20b") {
		t.Fatal("escaped path cell did not match its traffic template")
	}
	if frontierCellMatchesStall("https://api.example.test/Admin", host, hostOnly, "/admin") {
		t.Fatal("case-different path cell matched")
	}
	if !frontierCellMatchesStall("https://api.example.test/Admin", host, hostOnly, "/Admin") {
		t.Fatal("exact case path cell did not match")
	}
	if !frontierCellMatchesStall("https://[::1]/api", "[::1]", "::1", "/api") {
		t.Fatal("bracketed IPv6 URL cell did not match")
	}
	if frontierCellMatchesStall("https://api.example.test:8443/api", "api.example.test:443", "api.example.test", "/api") {
		t.Fatal("cell with a different explicit port matched")
	}
	if !frontierCellMatchesStall("https://api.example.test:8443/api", "api.example.test:8443", "api.example.test", "/api") {
		t.Fatal("same explicit port cell did not match")
	}
	if !frontierCellMatchesStall("https://api.example.test/api", "api.example.test:8443", "api.example.test", "/api") {
		t.Fatal("portless cell stopped matching an explicit-port exchange")
	}
	if frontierCellMatchesStall("https://api.example.test:8443/api", "api.example.test", "api.example.test", "/api") {
		t.Fatal("portless traffic marked an explicitly scoped port cell")
	}
}
