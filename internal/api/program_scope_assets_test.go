package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/jackc/pgx/v5"
)

func setupProgramAssetsAPITestDB(t *testing.T) {
	t.Helper()
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	db.SetDB(nil)
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	t.Setenv("AUTOAR_SILENT", "true")
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SetDB(nil) })
}

// replaceProgramScopes makes assets all that a platform has, as a sync of every
// program does.
func replaceProgramScopes(platform string, assets []db.ProgramScopeAsset) error {
	byHandle := map[string][]db.ProgramScopeAsset{}
	stored, err := db.ProgramScopeReads(platform)
	if err != nil {
		return err
	}
	for handle := range stored {
		byHandle[handle] = nil
	}
	for _, a := range assets {
		handle := strings.ToLower(a.Handle)
		byHandle[handle] = append(byHandle[handle], a)
	}
	for handle, list := range byHandle {
		if err := db.ReplaceProgramScopeFor(platform, handle, list); err != nil {
			return err
		}
	}
	return nil
}

func programAssetsTestEngine(role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/programs/assets", func(c *gin.Context) {
		if role != "" {
			c.Set("auth_role", role)
		}
		c.Next()
	}, apiListProgramAssets)
	return r
}

func getProgramAssets(t *testing.T, r *gin.Engine, query string) (int, db.ProgramScopeAssetPage) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/programs/assets"+query, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var page db.ProgramScopeAssetPage
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode response: %v; body=%s", err, w.Body.String())
		}
	}
	return w.Code, page
}

func TestProgramAssetsAPIFiltersAndPagination(t *testing.T) {
	setupProgramAssetsAPITestDB(t)
	platform := fmt.Sprintf("pg-api-%d", time.Now().UnixNano())
	if err := replaceProgramScopes(platform, []db.ProgramScopeAsset{
		{Platform: platform, Handle: "acme", ProgramName: "Acme", ProgramURL: "https://hackerone.com/acme", Asset: "app.acme.com", AssetType: "URL", InScope: true, Accounts: []string{"ops"}},
		{Platform: platform, Handle: "acme", ProgramName: "Acme", ProgramURL: "https://hackerone.com/acme", Asset: "com.acme.ios", AssetType: "APPLE_STORE_APP_ID", InScope: false, Accounts: []string{"mobile"}},
	}); err != nil {
		t.Fatal(err)
	}
	r := programAssetsTestEngine(roleAdmin)
	status, page := getProgramAssets(t, r, "?platform="+platform+"&scope=in&type=web&q=acme&account=OPS&limit=1&offset=0")
	if status != http.StatusOK || page.Total != 1 || len(page.Assets) != 1 {
		t.Fatalf("filtered response status=%d page=%+v", status, page)
	}
	a := page.Assets[0]
	if a.Asset != "app.acme.com" || a.TypeClass != "web" || a.ProgramURL != "https://hackerone.com/acme" || !a.Present {
		t.Fatalf("asset response shape = %+v", a)
	}
	if page.Limit != 1 || page.Offset != 0 || len(page.Facets.Platforms) != 1 {
		t.Fatalf("pagination/facets = %+v", page)
	}
	status, page = getProgramAssets(t, r, "?limit=1000")
	if status != http.StatusOK || page.Limit != 500 {
		t.Fatalf("limit was not bounded: status=%d limit=%d", status, page.Limit)
	}
	for _, query := range []string{"?scope=private", "?present=deleted", "?type=mobile", "?limit=nope", "?offset=-1"} {
		if status, _ := getProgramAssets(t, r, query); status != http.StatusBadRequest {
			t.Errorf("GET %s status = %d, want 400", query, status)
		}
	}
}

// The asset inventory is open to every signed-in user (v5.59.0: members see
// every page but Money Management).
func TestProgramAssetsAPIOpenToMembers(t *testing.T) {
	setupProgramAssetsAPITestDB(t)
	for _, role := range []string{roleAdmin, roleMember, roleViewer} {
		if status, _ := getProgramAssets(t, programAssetsTestEngine(role), "?scope=all&present=all"); status != http.StatusOK {
			t.Errorf("role %q status = %d, want 200", role, status)
		}
	}
}

func TestProgramAssetsAPIInternalErrorIsGenericPostgres(t *testing.T) {
	setupProgramAssetsAPITestDB(t)
	platform := fmt.Sprintf("pg-api-error-%d", time.Now().UnixNano())
	if err := replaceProgramScopes(platform, []db.ProgramScopeAsset{{
		Platform: platform, Handle: "acme", Asset: "app.acme.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}

	conn, err := pgx.Connect(context.Background(), os.Getenv("AUTOAR_TEST_PG_URL"))
	if err != nil {
		t.Fatal(err)
	}
	hiddenTable := fmt.Sprintf("program_scope_assets_hidden_%d", time.Now().UnixNano())
	if _, err := conn.Exec(context.Background(), `ALTER TABLE program_scope_assets RENAME TO `+hiddenTable); err != nil {
		_ = conn.Close(context.Background())
		t.Fatal(err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `ALTER TABLE `+hiddenTable+` RENAME TO program_scope_assets`)
		_ = conn.Close(context.Background())
	}()

	var logs strings.Builder
	previousLogOutput := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previousLogOutput)
	req := httptest.NewRequest(http.MethodGet, "/api/programs/assets?platform="+platform, nil)
	w := httptest.NewRecorder()
	programAssetsTestEngine(roleAdmin).ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
	}
	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode 500 response: %v", err)
	}
	if response["error"] != "failed to list program assets" {
		t.Fatalf("500 response leaked internal details: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "program_scope_assets") || strings.Contains(strings.ToLower(w.Body.String()), "relation") {
		t.Fatalf("500 response exposed SQL/schema text: %s", w.Body.String())
	}
	if !strings.Contains(logs.String(), "list program assets") || !strings.Contains(logs.String(), "program_scope_assets") {
		t.Fatalf("detailed database error was not logged: %q", logs.String())
	}
}
