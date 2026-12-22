package db

import (
	"cmp"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

type lateSchema struct {
	DB
	fail  error
	tries int
}

func (d *lateSchema) InitSchema() error {
	d.tries++
	return d.fail
}

func TestSchemaIsTriedAgainAfterAFailure(t *testing.T) {
	old := dbInstance
	t.Cleanup(func() { SetDB(old) })
	d := &lateSchema{fail: errors.New("connection refused")}
	SetDB(d)
	for range 3 {
		if err := EnsureSchema(); err == nil {
			t.Fatal("a schema that was not set up counts as set up")
		}
	}
	if d.tries != 1 {
		t.Fatalf("%d tries at once", d.tries)
	}
	d.fail, schemaAt = nil, time.Now().Add(-schemaRetry)
	for range 3 {
		if err := EnsureSchema(); err != nil {
			t.Fatalf("the failure stays although the database is back: %v", err)
		}
	}
	if d.tries != 2 {
		t.Fatalf("%d tries, want one more after the failure and none after the success", d.tries)
	}
}

// After a reboot of the server Postgres comes up later than AutoAR.
func TestWaitForALateDatabase(t *testing.T) {
	dsn := cmp.Or(os.Getenv("AUTOAR_TEST_PG_URL"), os.Getenv("AUTOAR_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	real := u.Host
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.Host = ln.Addr().String()
	ln.Close()
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "")
	t.Setenv("DATABASE_URL", u.String())
	old := dbInstance
	SetDB(nil)
	t.Cleanup(func() { SetDB(old) })
	if err := Wait(0); err == nil {
		t.Fatal("connected to nothing")
	}
	missing := *u
	missing.Host, missing.Path = real, "/no_such_database"
	t.Setenv("DATABASE_URL", missing.String())
	if start := time.Now(); Wait(20*time.Second) == nil || time.Since(start) > 5*time.Second {
		t.Fatal("waited for a database that said no")
	}
	t.Setenv("DATABASE_URL", u.String())
	go func() {
		time.Sleep(1500 * time.Millisecond)
		ln, err := net.Listen("tcp", u.Host)
		if err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { ln.Close() })
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if s, err := net.Dial("tcp", real); err == nil {
					defer s.Close()
					go io.Copy(s, c)
					io.Copy(c, s)
				}
			}()
		}
	}()
	if err := Wait(20 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(); err != nil {
		t.Fatal(err)
	}
}
