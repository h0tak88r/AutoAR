package db

import (
	"errors"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestProfileTimeoutBaseSchema(t *testing.T) {
	t.Parallel()
	// Exercise schema.sql alone, before the migration installs its constraint.
	d, err := openWithMigrations(scratchDSN(t, "profile_timeout"), fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec("INSERT INTO llm_profiles(name, format, model) VALUES ('bounds', 'openai', 'fixture')"); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int{-1, 0, 86400, -2, 86401} {
		_, err := d.Exec("UPDATE llm_profiles SET request_timeout_seconds=$1 WHERE name='bounds'", seconds)
		if seconds == -2 || seconds == 86401 {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Errorf("%d: expected a CHECK violation, got %v", seconds, err)
			}
		} else if err != nil {
			t.Errorf("%d: %v", seconds, err)
		}
	}
}

// TestProfileRequestTimeoutRoundTrip pins the request_timeout_seconds column
// through every read/write path: ProfileByID, ListProfiles, the insert, both
// update branches, and the [-1, 86400] clamp.
func TestProfileRequestTimeoutRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	id, err := d.SaveProfile(&LLMProfile{
		Name: "t-reqtimeout", Format: "openai", Model: "m", APIKey: "k",
		RequestTimeoutSeconds: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v p=%v", err, p)
	}
	if p.RequestTimeoutSeconds != 90 {
		t.Fatalf("keyed load: request_timeout_seconds=%d want 90", p.RequestTimeoutSeconds)
	}
	ps, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var found *LLMProfile
	for _, x := range ps {
		if x.ID == id {
			found = x
		}
	}
	if found == nil || found.RequestTimeoutSeconds != 90 {
		t.Fatalf("list load: %+v", found)
	}

	// Update without a key takes the keep-existing-key UPDATE branch.
	p.APIKey = ""
	p.RequestTimeoutSeconds = -1
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	after, err := d.ProfileByID(id)
	if err != nil || after == nil || after.RequestTimeoutSeconds != -1 {
		t.Fatalf("blank-key update: %+v %v", after, err)
	}

	// Update with a key takes the keyed UPDATE branch; values above 86400 clamp.
	p.APIKey = "k2"
	p.RequestTimeoutSeconds = 86401
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	clamped, err := d.ProfileByID(id)
	if err != nil || clamped == nil || clamped.RequestTimeoutSeconds != 86400 {
		t.Fatalf("keyed update upper clamp: %+v %v", clamped, err)
	}

	// Explicit zero selects the default and must persist as 0 (not inherit).
	p.RequestTimeoutSeconds = 0
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if zeroed, err := d.ProfileByID(id); err != nil || zeroed == nil || zeroed.RequestTimeoutSeconds != 0 {
		t.Fatalf("explicit zero: %+v %v", zeroed, err)
	}

	// Values below -1 clamp to -1 (disabled).
	p.RequestTimeoutSeconds = -50
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if lower, err := d.ProfileByID(id); err != nil || lower == nil || lower.RequestTimeoutSeconds != -1 {
		t.Fatalf("lower clamp: %+v %v", lower, err)
	}
}

func TestProfileOmittedTimeoutKeepsLatestWrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	p := LLMProfile{Name: "timeout-preserve", Format: "openai", Model: "m", RequestTimeoutSeconds: 90}
	id, err := d.SaveProfile(&p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec("DELETE FROM llm_profiles WHERE id=$1", id)
	p.ID = id
	for _, key := range []string{"", "replacement"} {
		// Simulate another save between the handler's read and its update.
		stale := p
		stale.KeepRequestTimeout = true
		stale.APIKey = key
		if _, err := d.Exec("UPDATE llm_profiles SET request_timeout_seconds=600 WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SaveProfile(&stale); err != nil {
			t.Fatal(err)
		}
		got, err := d.ProfileByID(id)
		if err != nil || got == nil || got.RequestTimeoutSeconds != 600 || stale.RequestTimeoutSeconds != 600 {
			t.Fatalf("omitted timeout must retain and return 600, returned %d (err %v)", stale.RequestTimeoutSeconds, err)
		}
	}
}

func TestProfilePriceFailureRollsBackTimeout(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	p := LLMProfile{Name: "timeout-price", Format: "openai", Model: "m", RequestTimeoutSeconds: 90}
	defer d.Exec("DELETE FROM llm_profiles WHERE name=$1", p.Name)
	p.PriceInputPerM = 1_000_000 // outside NUMERIC(12,6)
	if _, err := d.SaveProfile(&p); err == nil {
		t.Fatal("expected insert to reject an out-of-range price")
	}
	var rows int
	if err := d.QueryRow("SELECT count(*) FROM llm_profiles WHERE name=$1", p.Name).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rejected insert left %d profiles (err %v)", rows, err)
	}
	p.PriceInputPerM = 2.5
	p.ID, err = d.SaveProfile(&p)
	if err != nil {
		t.Fatal(err)
	}
	p.RequestTimeoutSeconds, p.PriceInputPerM = 600, 1_000_000
	for _, key := range []string{"", "replacement"} {
		p.APIKey = key
		if _, err := d.SaveProfile(&p); err == nil {
			t.Fatal("expected update to reject an out-of-range price")
		}
		got, err := d.ProfileByID(p.ID)
		if err != nil || got == nil || got.RequestTimeoutSeconds != 90 || got.PriceInputPerM != 2.5 {
			t.Fatalf("rejected update changed timeout or price (err %v)", err)
		}
	}
}
