package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// Limits for AutoAR's members inside the routes they may use.

// connectorRulePrefix starts the name of the rule AutoAR keeps for a connector it
// calls sensitive: mail, phone numbers, accounts, payments.
const connectorRulePrefix = "AutoAR: approve every call to "

var (
	errAdminApproves = errors.New("only an admin can approve this: the connector is marked sensitive in AutoAR")
	errNoApproval    = errors.New("this request does not exist any more")
)

func approveStatus(err error) int {
	switch {
	case errors.Is(err, errAdminApproves):
		return http.StatusForbidden
	case errors.Is(err, errNoApproval):
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// mayApprove reports whether the caller may allow the waiting call id. A member
// may still refuse any.
func (s *Server) mayApprove(r *http.Request, id int64) error {
	if !isMember(r) {
		return nil
	}
	p, err := s.m.PG().GetInterceptPending(id)
	if err != nil {
		return err
	}
	if p == nil {
		return errNoApproval
	}
	rules, err := s.m.PG().ListInterceptRules()
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if !strings.HasPrefix(rule.Name, connectorRulePrefix) {
			continue
		}
		if re, err := regexp.Compile(rule.Pattern); err != nil || re.MatchString(p.ToolName) {
			return errAdminApproves
		}
	}
	return nil
}

// unmasked refuses a member's change that contains the mask: the page showed it in
// the place of a password or key, and saving it would destroy that. The answer to
// an accepted change is masked: most return the whole record.
func (s *Server) unmasked(h http.HandlerFunc) http.HandlerFunc {
	h = s.masked(h)
	return func(w http.ResponseWriter, r *http.Request) {
		if isMember(r) && r.Body != nil {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, decodeMaxBytes))
			if err != nil {
				writeErr(w, 413, "the request is too large")
				return
			}
			if bytes.Contains(body, []byte(secretMask)) {
				writeErr(w, 409, "this text has a hidden password or key in it ("+secretMask+"), so only an admin can change it")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		h(w, r)
	}
}

// privateAddress is the refusal of publicDial.
type privateAddress struct{ addr netip.Addr }

func (e *privateAddress) Error() string {
	return e.addr.String() + " is not a public address: only an admin can send requests to it"
}

// publicDial connects a member's replayed request to public addresses only and
// stores a refusal in private. The engine's own network holds its database,
// AutoAR and, in a cloud, the metadata service.
func (s *Server) publicDial(private *atomic.Pointer[privateAddress]) traffic.PinDial {
	policy, perr := sandbox.NewEgressPolicy("", nil, nil, nil)
	if perr == nil {
		policy.Never = scopeguard.Never(s.ownAddrs()...)
	}
	return func(ctx context.Context, network, target string, open traffic.DialFunc) (net.Conn, error) {
		if perr != nil {
			return nil, perr
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if !policy.AddrAllowed(a) {
				no := &privateAddress{a.Unmap()}
				private.Store(no)
				return nil, no
			}
		}
		err = fmt.Errorf("%s has no address", host)
		for _, a := range addrs {
			var c net.Conn
			if c, err = open(ctx, network, net.JoinHostPort(a.Unmap().String(), port)); err == nil {
				return c, nil
			}
		}
		return nil, err
	}
}
