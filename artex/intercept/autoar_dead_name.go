package intercept

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// UnresolvedNameError reports an approval of a name that has no address: nothing was opened.
// It wraps db.ErrTargetPinEmpty and, when the request was closed with it, ErrAlreadyDecided.
type UnresolvedNameError struct {
	Host   string
	Cause  error
	Closed bool
}

func (e *UnresolvedNameError) Error() string {
	if e.Closed {
		return fmt.Sprintf("Nothing was opened: %s has no address (%v), so nothing can connect to it. This request is closed now, and the hunt goes on without it.", e.Host, e.Cause)
	}
	return fmt.Sprintf("Nothing was opened: the address of %s could not be looked up right now (%v). The request stays open: Allow tries again, Deny closes it.", e.Host, e.Cause)
}

func (e *UnresolvedNameError) Unwrap() []error {
	if e.Closed {
		return []error{ErrAlreadyDecided, db.ErrTargetPinEmpty}
	}
	return []error{db.ErrTargetPinEmpty}
}

// nameIsDead reports whether a failed lookup is the last word on host. A name without a dot,
// such as x, stands in no public DNS, and many resolvers answer it with a server failure
// instead of "no such host": its request stayed open, and every Allow failed.
func nameIsDead(host string, err error) bool {
	return errors.Is(err, errNoSuchHost) || !strings.Contains(host, ".") && !errors.Is(err, errLookupTimeout)
}
