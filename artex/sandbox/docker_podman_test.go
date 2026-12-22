package sandbox

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Podman's Docker-compatible API rejects the uid=/gid= tmpfs options Docker
// accepts ("unknown mount option"); it needs U, which chowns the tmpfs to the
// container user.
func TestTmpfsOwnerFollowsEngine(t *testing.T) {
	for _, tc := range []struct {
		name, libpod, want string
	}{
		{"docker", "", fmt.Sprintf("uid=%d,gid=%d", WorkerUID, WorkerGID)},
		{"podman", "5.8.9", "U"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.libpod != "" {
					w.Header().Set("Libpod-Api-Version", tc.libpod)
				}
				w.Write([]byte("OK"))
			}))
			t.Cleanup(srv.Close)
			b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
			b.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}
			// No Ping first: the create path must detect the engine on its own.
			if got := b.tmpfsOwner(context.Background()); got != tc.want {
				t.Fatalf("tmpfsOwner() = %q, want %q", got, tc.want)
			}
		})
	}
}
