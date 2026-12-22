package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"

	"github.com/Autumn-27/artex/db"
)

type skillUsageCaptureDriver struct {
	skills chan string
}

var (
	skillUsageCaptured     = make(chan string, 16)
	registerSkillUsageOnce sync.Once
)

type skillUsageCaptureConn struct {
	skills chan string
}

func (d *skillUsageCaptureDriver) Open(string) (driver.Conn, error) {
	return &skillUsageCaptureConn{skills: d.skills}, nil
}

func (c *skillUsageCaptureConn) Prepare(string) (driver.Stmt, error) {
	return nil, driver.ErrSkip
}

func (c *skillUsageCaptureConn) Close() error { return nil }

func (c *skillUsageCaptureConn) Begin() (driver.Tx, error) {
	return nil, driver.ErrSkip
}

func (c *skillUsageCaptureConn) ExecContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Result, error) {
	c.skills <- args[0].Value.(string)
	return driver.RowsAffected(1), nil
}

func TestSkillUsageRecordTruncatesUnknownNameAtRuneBoundary(t *testing.T) {
	cases := []struct {
		label string
		name  string
		want  string
	}{
		{label: "three-byte rune crossing", name: strings.Repeat("a", 127) + "€", want: strings.Repeat("a", 127)},
		{label: "exactly 128 ASCII bytes", name: strings.Repeat("a", 128), want: strings.Repeat("a", 128)},
		{label: "short name", name: "short-name", want: "short-name"},
		{label: "four-byte rune crossing", name: strings.Repeat("a", 126) + "😀", want: strings.Repeat("a", 126)},
		{label: "complete three-byte rune at limit", name: strings.Repeat("a", 125) + "€", want: strings.Repeat("a", 125) + "€"},
		{label: "one-byte ASCII overflow", name: strings.Repeat("a", 129), want: strings.Repeat("a", 128)},
		{label: "two-byte rune crossing", name: strings.Repeat("a", 127) + "é", want: strings.Repeat("a", 127)},
		{label: "complete four-byte rune at limit", name: strings.Repeat("a", 124) + "😀", want: strings.Repeat("a", 124) + "😀"},
		{label: "dense three-byte runes crossing", name: strings.Repeat("€", 43), want: strings.Repeat("€", 42)},
		{label: "combining mark crossing", name: strings.Repeat("a", 127) + "\u0301", want: strings.Repeat("a", 127)},
	}

	registerSkillUsageOnce.Do(func() {
		sql.Register("skill_usage_capture", &skillUsageCaptureDriver{skills: skillUsageCaptured})
	})
	sqlDB, err := sql.Open("skill_usage_capture", "")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	m := &meteredSkill{pg: &db.DB{DB: sqlDB}}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"name": tc.name})
			if err != nil {
				t.Fatal(err)
			}
			m.record(raw)
			var got string
			select {
			case got = <-skillUsageCaptured:
			default:
				t.Fatalf("record(%q) did not insert a skill_usage row", tc.name)
			}
			if !utf8.ValidString(got) {
				t.Errorf("record(%q) produced invalid UTF-8", tc.name)
			}
			if len(got) > maxLedgerSkillName {
				t.Errorf("record(%q) produced %d bytes, want at most %d", tc.name, len(got), maxLedgerSkillName)
			}
			if got != tc.want {
				t.Errorf("record(%q) stored %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestSkillUsageRecordPreservesLongInstalledSkillNames(t *testing.T) {
	registerSkillUsageOnce.Do(func() {
		sql.Register("skill_usage_capture", &skillUsageCaptureDriver{skills: skillUsageCaptured})
	})
	sqlDB, err := sql.Open("skill_usage_capture", "")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	prefix := strings.Repeat("a", maxLedgerSkillName)
	first := prefix + "-first"
	second := prefix + "-second"
	reg := skill.NewRegistry(
		skill.Skill{Name: "first", Dir: filepath.Join("skills", first)},
		skill.Skill{Name: "second", Dir: filepath.Join("skills", second)},
	)
	m := &meteredSkill{pg: &db.DB{DB: sqlDB}, reg: reg}

	for _, tc := range []struct {
		invoked string
		want    string
	}{
		{invoked: "first", want: first},
		{invoked: "second", want: second},
	} {
		raw, err := json.Marshal(map[string]string{"name": tc.invoked})
		if err != nil {
			t.Fatal(err)
		}
		m.record(raw)
		select {
		case got := <-skillUsageCaptured:
			if got != tc.want {
				t.Errorf("record(%q) stored %q, want full canonical name %q", tc.invoked, got, tc.want)
			}
		default:
			t.Fatalf("record(%q) did not insert a skill_usage row", tc.invoked)
		}
	}
}
