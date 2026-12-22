package server

import (
	"slices"
	"testing"
)

func TestNamedAccounts(t *testing.T) {
	shop := []string{"maya.lind@example.test", "tomas.reed@example.test", "rhea@fernhill.example.test"}
	plus := []string{"hunter+1@example.test", "hunter+12@example.test", "admin"}
	for _, c := range []struct {
		logins []string
		text   string
		want   []string
	}{
		{shop, `only as Tomas.Reed@example.test with the saved task credential "session:tomas.reed@example.test"`, shop[1:2]},
		{shop, "maya buys, then tomas sends the same request", shop[:2]},
		{shop, "as the seller rhea@fernhill.example.test, item sold by mayahem", shop[2:]},
		{shop, "signed out, POST /hooks/cards", shop},
		{plus, "as hunter+1@example.test change the name", plus[:1]},
		{plus, "as hunter+12 change the name", plus[1:2]},
		{plus, "as hunter change the name", plus},
		{plus, "the administrator page as admin", plus[2:]},
		{nil, "as maya", nil},
	} {
		if got := namedAccounts(c.logins, c.text); !slices.Equal(got, c.want) {
			t.Errorf("%q names %v, want %v", c.text, got, c.want)
		}
	}
}
