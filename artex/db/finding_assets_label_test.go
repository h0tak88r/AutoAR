package db

import "testing"

func TestAssetRowLabelBracketsIPv6ServicePort(t *testing.T) {
	t.Parallel()
	cases := []struct {
		row  assetRow
		want string
	}{
		{assetRow{kind: "service", ip: "2001:db8::1", port: 445}, "[2001:db8::1]:445"},
		{assetRow{kind: "service", ip: "10.0.0.5", port: 445}, "10.0.0.5:445"},
		{assetRow{kind: "service", domain: "smb.example.com", port: 445}, "smb.example.com:445"},
	}
	for _, c := range cases {
		if got := c.row.label(); got != c.want {
			t.Errorf("label(%+v) = %q, want %q", c.row, got, c.want)
		}
	}
}
