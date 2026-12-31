package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// port and status_code are INTEGER columns, so a value outside 32 bits must be
// rejected while the DSL is compiled, not by the database when the query runs.
func TestValidateDSLRejectsNumericValuesOutsideInt32(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"port", "status_code", "status"} {
		for _, op := range []string{"=", "==", "!=", ">", ">=", "<", "<="} {
			for _, value := range []string{"2147483647", "-2147483648"} {
				dsl := field + op + value
				if err := ValidateDSL(dsl); err != nil {
					t.Errorf("%s: %v, want it accepted", dsl, err)
				}
			}
			for _, value := range []string{"2147483648", "-2147483649", "99999999999999999999"} {
				dsl := field + op + value
				want := "field " + field + " value out of range: " + value
				if err := ValidateDSL(dsl); err == nil || !strings.HasPrefix(err.Error(), want) {
					t.Errorf("%s: got %v, want %q", dsl, err, want)
				}
			}
		}
	}
}

// A value that is not an integer keeps its own message, even when it starts with
// more digits than 32 bits hold. company_id and task_id are BIGINT columns and
// take the whole 64-bit range.
func TestValidateDSLIntegerMessagesAndBigintFields(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"abc", "1.5", "99999999999x"} {
		want := "field port requires an integer value: " + value
		if err := ValidateDSL("port=" + value); err == nil || err.Error() != want {
			t.Errorf("port=%s: got %v, want %q", value, err, want)
		}
	}
	for _, dsl := range []string{"company_id=9223372036854775807", "task_id=2147483648"} {
		if err := ValidateDSL(dsl); err != nil {
			t.Errorf("%s: %v, want it accepted", dsl, err)
		}
	}
}

// The extremes ValidateDSL accepts must also run in the database, on both query
// paths, and the agents' scoped path must report the same range error.
func TestQueryDSLNumericValuesAtInt32Limits(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	marker := fmt.Sprintf("int4%d.invalid", time.Now().UnixNano())
	var id int64
	if err := d.QueryRow(`INSERT INTO assets(type,url,service_type,domain,root_domain,status_code,last_seen)
		VALUES ('service',$1,'http',$2,$2,2147483647,now()) RETURNING id`, "http://"+marker+"/", marker).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, id) })

	for clause, want := range map[string]int{
		"status_code==2147483647":  1,
		"status>-2147483648":       1,
		"status_code<=-2147483648": 0,
		"port=2147483647":          0,
		"port!=-2147483648":        1,
	} {
		dsl := "domain=" + marker + " AND " + clause
		got, err := assets.QueryDSL(dsl, "service", 0, 50, 0)
		if err != nil {
			t.Fatalf("%s: %v", dsl, err)
		}
		n, err := assets.CountDSL(dsl, "service", 0)
		if err != nil {
			t.Fatalf("%s: %v", dsl, err)
		}
		if len(got) != want || n != want {
			t.Errorf("%s: got %d assets, count %d, want %d", dsl, len(got), n, want)
		}
	}

	_, err := assets.QueryDSLInScope("port=2147483648", "", 1, 50, 0)
	if err == nil || !strings.Contains(err.Error(), "value out of range") {
		t.Errorf("QueryDSLInScope: got %v, want a range error", err)
	}
}
