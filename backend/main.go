package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"nuclei-gui/clientdb"
	"nuclei-gui/scanner"

	"github.com/pocketbase/pocketbase"
	"github.com/pocketbase/pocketbase/core"
)

var app *pocketbase.PocketBase

var (
	errUnauthorized = errors.New("unauthorized")
	errForbidden    = errors.New("forbidden")
	errNotFound     = errors.New("not found")
)

type ScanRequest struct {
	Domain    string   `json:"domain"`
	Targets   []string `json:"targets"`
	Templates []string `json:"templates"`
	Severity  []string `json:"severity"`
}

func main() {
	app = pocketbase.New()

	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		se.Router.GET("/{path...}", func(e *core.RequestEvent) error {
			path := e.Request.PathValue("path")
			if path == "" {
				path = "index.html"
			}
			http.ServeFile(e.Response, e.Request, "pb_public/"+path)
			return nil
		})

		se.Router.GET("/api/ping", func(e *core.RequestEvent) error {
			return e.JSON(http.StatusOK, map[string]string{"status": "ok"})
		})

		// Public — no auth required
		se.Router.GET("/api/setup", handleSetup)
		se.Router.POST("/api/bootstrap", handleBootstrap)

		// Client management (admin only for create/delete; list filtered by role)
		se.Router.GET("/api/clients", handleListClients)
		se.Router.POST("/api/clients", handleCreateClient)
		se.Router.DELETE("/api/clients/{id}", handleDeleteClient)

		// Per-client data (auth + client access check)
		se.Router.GET("/api/clients/{id}/targets", handleListTargets)
		se.Router.POST("/api/clients/{id}/targets", handleAddTarget)
		se.Router.DELETE("/api/clients/{id}/targets/{targetId}", handleDeleteTarget)
		se.Router.GET("/api/clients/{id}/scans", handleListScans)
		se.Router.GET("/api/clients/{id}/findings", handleListFindings)
		se.Router.GET("/api/clients/{id}/subdomains", handleListSubdomains)

		// Per-client scans (auth + client access check)
		se.Router.POST("/api/clients/{id}/scan/subfinder", handleSubfinder)
		se.Router.POST("/api/clients/{id}/scan/nuclei", handleNuclei)
		se.Router.POST("/api/clients/{id}/scan/full", handleFullScan)
		se.Router.POST("/api/clients/{id}/scan/all-targets", handleScanAllTargets)

		// User management (admin only)
		se.Router.GET("/api/users", handleListUsers)
		se.Router.POST("/api/users", handleCreateUser)
		se.Router.PATCH("/api/users/{userId}", handleUpdateUser)
		se.Router.DELETE("/api/users/{userId}", handleDeleteUser)

		if err := setupCollections(app); err != nil {
			log.Printf("collection setup error: %v", err)
		}
		ensureUsersSetup()

		log.Println("Nuclei GUI ready")
		return se.Next()
	})

	if err := app.Start(); err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
}

// ── Collection setup ──────────────────────────────────────────────────────────

func setupCollections(app *pocketbase.PocketBase) error {
	existing, _ := app.FindCollectionByNameOrId("clients")
	emptyRule := ""
	if existing != nil {
		existing.ListRule = &emptyRule
		existing.ViewRule = &emptyRule
		existing.CreateRule = &emptyRule
		existing.UpdateRule = &emptyRule
		existing.DeleteRule = &emptyRule
		return app.Save(existing)
	}
	col := core.NewBaseCollection("clients")
	col.ListRule = &emptyRule
	col.ViewRule = &emptyRule
	col.CreateRule = &emptyRule
	col.UpdateRule = &emptyRule
	col.DeleteRule = &emptyRule
	col.Fields.Add(&core.TextField{Name: "name", Required: true})
	return app.Save(col)
}

// ensureUsersSetup adds role and allowed_clients fields to the built-in users
// auth collection if they don't exist yet.
func ensureUsersSetup() {
	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		log.Printf("users collection not found (will be created on first run): %v", err)
		return
	}
	modified := false
	if users.Fields.GetByName("role") == nil {
		users.Fields.Add(&core.TextField{Name: "role"})
		modified = true
	}
	if users.Fields.GetByName("allowed_clients") == nil {
		users.Fields.Add(&core.JSONField{Name: "allowed_clients"})
		modified = true
	}
	if modified {
		if err := app.Save(users); err != nil {
			log.Printf("failed to extend users collection: %v", err)
		} else {
			log.Println("extended users collection: added role + allowed_clients")
		}
	}
}

// ── Auth helpers ──────────────────────────────────────────────────────────────

func isAdmin(auth *core.Record) bool {
	return auth != nil && auth.GetString("role") == "admin"
}

func hasClientAccess(auth *core.Record, clientID string) bool {
	if isAdmin(auth) {
		return true
	}
	raw := auth.Get("allowed_clients")
	ids, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, v := range ids {
		if s, ok := v.(string); ok && s == clientID {
			return true
		}
	}
	return false
}

func authErr(e *core.RequestEvent, err error) error {
	switch err {
	case errUnauthorized:
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	case errForbidden:
		return e.JSON(http.StatusForbidden, map[string]string{"error": "access denied"})
	default:
		return e.JSON(http.StatusNotFound, map[string]string{"error": err.Error()})
	}
}

// openClientDB verifies auth, client existence, and access, then opens the DB.
func openClientDB(e *core.RequestEvent) (*sql.DB, string, error) {
	if e.Auth == nil {
		return nil, "", errUnauthorized
	}
	id := e.Request.PathValue("id")
	if _, err := app.FindRecordById("clients", id); err != nil {
		return nil, id, errNotFound
	}
	if !hasClientAccess(e.Auth, id) {
		return nil, id, errForbidden
	}
	db, err := clientdb.Open(id)
	return db, id, err
}

// ── Setup / Bootstrap ─────────────────────────────────────────────────────────

func handleSetup(e *core.RequestEvent) error {
	records, _ := app.FindRecordsByFilter("users", "", "", 1, 0)
	return e.JSON(http.StatusOK, map[string]bool{"needs_setup": len(records) == 0})
}

func handleBootstrap(e *core.RequestEvent) error {
	records, _ := app.FindRecordsByFilter("users", "", "", 1, 0)
	if len(records) > 0 {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "setup already complete"})
	}
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(e.Request.Body).Decode(&body); err != nil || body.Email == "" || body.Password == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "email and password required"})
	}
	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	rec := core.NewRecord(col)
	rec.Set("email", body.Email)
	rec.Set("password", body.Password)
	rec.Set("passwordConfirm", body.Password)
	rec.Set("name", body.Name)
	rec.Set("role", "admin")
	rec.Set("allowed_clients", []string{})
	if err := app.Save(rec); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, map[string]string{"status": "admin created"})
}

// ── Client management ─────────────────────────────────────────────────────────

func handleListClients(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	records, err := app.FindRecordsByFilter("clients", "", "-id", 500, 0)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	clients := make([]map[string]string, 0)
	for _, r := range records {
		if hasClientAccess(e.Auth, r.Id) {
			clients = append(clients, map[string]string{"id": r.Id, "name": r.GetString("name")})
		}
	}
	return e.JSON(http.StatusOK, clients)
}

func handleCreateClient(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(e.Request.Body).Decode(&body); err != nil || body.Name == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "name is required"})
	}
	col, err := app.FindCollectionByNameOrId("clients")
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	rec := core.NewRecord(col)
	rec.Set("name", body.Name)
	if err := app.Save(rec); err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	db, err := clientdb.Open(rec.Id)
	if err != nil {
		app.Delete(rec)
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": "failed to create client db: " + err.Error()})
	}
	db.Close()
	return e.JSON(http.StatusOK, map[string]string{"id": rec.Id, "name": body.Name})
}

func handleDeleteClient(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	id := e.Request.PathValue("id")
	rec, err := app.FindRecordById("clients", id)
	if err != nil {
		return e.JSON(http.StatusNotFound, map[string]string{"error": "client not found"})
	}
	if err := app.Delete(rec); err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	clientdb.Delete(id)
	return e.JSON(http.StatusOK, map[string]string{"status": "deleted"})
}

// ── Per-client data ───────────────────────────────────────────────────────────

func handleListTargets(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	targets, err := clientdb.ListTargets(db)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	if targets == nil {
		targets = []clientdb.Target{}
	}
	return e.JSON(http.StatusOK, targets)
}

func handleAddTarget(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	var body struct {
		Domain string `json:"domain"`
		Notes  string `json:"notes"`
	}
	if err := json.NewDecoder(e.Request.Body).Decode(&body); err != nil || body.Domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "domain is required"})
	}
	t, err := clientdb.AddTarget(db, body.Domain, body.Notes)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, t)
}

func handleDeleteTarget(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	if err := clientdb.DeleteTarget(db, e.Request.PathValue("targetId")); err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, map[string]string{"status": "deleted"})
}

func handleListScans(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	scans, err := clientdb.ListScans(db)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	if scans == nil {
		scans = []clientdb.Scan{}
	}
	return e.JSON(http.StatusOK, scans)
}

func handleListFindings(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	findings, err := clientdb.ListFindings(db, e.Request.URL.Query().Get("scan_id"))
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	if findings == nil {
		findings = []clientdb.Finding{}
	}
	return e.JSON(http.StatusOK, findings)
}

func handleListSubdomains(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()
	subs, err := clientdb.ListSubdomains(db, e.Request.URL.Query().Get("domain"))
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	if subs == nil {
		subs = []clientdb.Subdomain{}
	}
	return e.JSON(http.StatusOK, subs)
}

// ── Per-client scans ──────────────────────────────────────────────────────────

func handleSubfinder(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()

	var req ScanRequest
	if err := json.NewDecoder(e.Request.Body).Decode(&req); err != nil || req.Domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "domain is required"})
	}

	scan, err := clientdb.InsertScan(db, req.Domain, "subfinder")
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}

	subdomains := []string{}
	subOut := make(chan string, 100)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range subOut {
			if line != "" {
				subdomains = append(subdomains, line)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if err := scanner.RunSubfinder(ctx, req.Domain, subOut); err != nil {
		log.Printf("subfinder error for %s: %v", req.Domain, err)
	}
	close(subOut)
	wg.Wait()

	for _, sub := range subdomains {
		clientdb.UpsertSubdomain(db, scan.ID, req.Domain, sub, "", "", "")
	}

	httpxOut := make(chan scanner.HttpxResult, 100)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for r := range httpxOut {
			if r.Input == "" {
				continue
			}
			clientdb.UpsertSubdomain(db, scan.ID, req.Domain, r.Input,
				fmt.Sprintf("%d", r.StatusCode), r.Title, strings.Join(r.Tech, ", "))
		}
	}()
	if err := scanner.RunHttpx(ctx, subdomains, httpxOut); err != nil {
		log.Printf("httpx error for %s: %v", req.Domain, err)
	}
	close(httpxOut)
	wg.Wait()

	clientdb.FinishScan(db, scan.ID, len(subdomains))
	return e.JSON(http.StatusOK, map[string]any{
		"scan_id": scan.ID,
		"count":   len(subdomains),
		"results": subdomains,
	})
}

func handleNuclei(e *core.RequestEvent) error {
	db, _, err := openClientDB(e)
	if err != nil {
		return authErr(e, err)
	}
	defer db.Close()

	var req ScanRequest
	if err := json.NewDecoder(e.Request.Body).Decode(&req); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	if len(req.Targets) == 0 {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "no targets provided"})
	}

	scan, err := clientdb.InsertScan(db, req.Targets[0], "nuclei")
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}

	output := make(chan string, 100)
	findings := []map[string]any{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range output {
			var f map[string]any
			if err := json.Unmarshal([]byte(line), &f); err == nil {
				findings = append(findings, f)
				clientdb.SaveFinding(db, scan.ID, req.Targets[0], f)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	opts := scanner.NucleiOptions{Targets: req.Targets, Templates: req.Templates, Severity: req.Severity}
	if err := scanner.RunNuclei(ctx, opts, output); err != nil {
		log.Printf("nuclei error: %v", err)
	}
	close(output)
	wg.Wait()

	clientdb.FinishScan(db, scan.ID, len(findings))
	return e.JSON(http.StatusOK, map[string]any{
		"scan_id":  scan.ID,
		"count":    len(findings),
		"findings": findings,
	})
}

func handleFullScan(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	id := e.Request.PathValue("id")
	if _, err := app.FindRecordById("clients", id); err != nil {
		return e.JSON(http.StatusNotFound, map[string]string{"error": "client not found"})
	}
	if !hasClientAccess(e.Auth, id) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "access denied"})
	}
	var req ScanRequest
	json.NewDecoder(e.Request.Body).Decode(&req)
	if req.Domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "domain is required"})
	}
	severity := req.Severity
	if len(severity) == 0 {
		severity = []string{"critical", "high", "medium", "low", "info"}
	}
	go runFullScanForClient(id, req.Domain, severity)
	return e.JSON(http.StatusOK, map[string]string{"status": "scan started", "domain": req.Domain})
}

func handleScanAllTargets(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	id := e.Request.PathValue("id")
	if _, err := app.FindRecordById("clients", id); err != nil {
		return e.JSON(http.StatusNotFound, map[string]string{"error": "client not found"})
	}
	if !hasClientAccess(e.Auth, id) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "access denied"})
	}
	var req ScanRequest
	json.NewDecoder(e.Request.Body).Decode(&req)
	if len(req.Severity) == 0 {
		req.Severity = []string{"critical", "high", "medium", "low", "info"}
	}
	db, err := clientdb.Open(id)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	targets, err := clientdb.ListActiveTargets(db)
	db.Close()
	if err != nil || len(targets) == 0 {
		return e.JSON(http.StatusOK, map[string]string{"status": "no active targets found"})
	}
	domains := make([]string, 0, len(targets))
	for _, t := range targets {
		domains = append(domains, t.Domain)
	}
	go func() {
		log.Printf("[all-targets:%s] scanning %d domains", id, len(domains))
		for i, domain := range domains {
			log.Printf("[all-targets:%s] %d/%d: %s", id, i+1, len(domains), domain)
			runFullScanForClient(id, domain, req.Severity)
		}
		log.Printf("[all-targets:%s] complete", id)
	}()
	return e.JSON(http.StatusOK, map[string]any{
		"status":  "scanning all targets",
		"count":   len(domains),
		"domains": domains,
	})
}

func runFullScanForClient(clientID, domain string, severity []string) {
	db, err := clientdb.Open(clientID)
	if err != nil {
		log.Printf("[full:%s] failed to open db: %v", domain, err)
		return
	}
	defer db.Close()

	scan, err := clientdb.InsertScan(db, domain, "full")
	if err != nil {
		log.Printf("[full:%s] failed to insert scan: %v", domain, err)
		return
	}

	ctx := context.Background()
	var wg sync.WaitGroup

	subOut := make(chan string, 100)
	subdomains := []string{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range subOut {
			if line != "" {
				subdomains = append(subdomains, line)
			}
		}
	}()
	if err := scanner.RunSubfinder(ctx, domain, subOut); err != nil {
		log.Printf("[full:%s] subfinder error: %v", domain, err)
	}
	close(subOut)
	wg.Wait()
	log.Printf("[full:%s] subfinder: %d subdomains", domain, len(subdomains))

	probeTargets := subdomains
	if len(probeTargets) == 0 {
		probeTargets = []string{domain}
	}

	httpxOut := make(chan scanner.HttpxResult, 100)
	liveHosts := []string{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for r := range httpxOut {
			if r.URL == "" {
				continue
			}
			liveHosts = append(liveHosts, r.URL)
			sub := r.Input
			if sub == "" {
				sub = r.URL
			}
			clientdb.UpsertSubdomain(db, scan.ID, domain, sub,
				fmt.Sprintf("%d", r.StatusCode), r.Title, strings.Join(r.Tech, ", "))
		}
	}()
	if err := scanner.RunHttpx(ctx, probeTargets, httpxOut); err != nil {
		log.Printf("[full:%s] httpx error: %v", domain, err)
	}
	close(httpxOut)
	wg.Wait()
	log.Printf("[full:%s] httpx: %d live hosts", domain, len(liveHosts))

	if len(liveHosts) == 0 {
		liveHosts = []string{domain}
	}

	nucleiCtx, nucleiCancel := context.WithTimeout(ctx, 60*time.Minute)
	defer nucleiCancel()

	nucleiOut := make(chan string, 100)
	count := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range nucleiOut {
			var f map[string]any
			if err := json.Unmarshal([]byte(line), &f); err == nil {
				clientdb.SaveFinding(db, scan.ID, domain, f)
				count++
			}
		}
	}()
	opts := scanner.NucleiOptions{Targets: liveHosts, Severity: severity}
	if err := scanner.RunNuclei(nucleiCtx, opts, nucleiOut); err != nil {
		log.Printf("[full:%s] nuclei error: %v", domain, err)
	}
	close(nucleiOut)
	wg.Wait()
	log.Printf("[full:%s] nuclei: %d findings", domain, count)

	clientdb.FinishScan(db, scan.ID, count)
}

// ── User management (admin only) ──────────────────────────────────────────────

func handleListUsers(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	records, err := app.FindRecordsByFilter("users", "", "-id", 100, 0)
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	users := make([]map[string]any, 0, len(records))
	for _, r := range records {
		users = append(users, map[string]any{
			"id":              r.Id,
			"email":           r.GetString("email"),
			"name":            r.GetString("name"),
			"role":            r.GetString("role"),
			"allowed_clients": r.Get("allowed_clients"),
		})
	}
	return e.JSON(http.StatusOK, users)
}

func handleCreateUser(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	var body struct {
		Email          string   `json:"email"`
		Password       string   `json:"password"`
		Name           string   `json:"name"`
		Role           string   `json:"role"`
		AllowedClients []string `json:"allowed_clients"`
	}
	if err := json.NewDecoder(e.Request.Body).Decode(&body); err != nil || body.Email == "" || body.Password == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "email and password required"})
	}
	if body.Role == "" {
		body.Role = "analyst"
	}
	if body.AllowedClients == nil {
		body.AllowedClients = []string{}
	}
	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	rec := core.NewRecord(col)
	rec.Set("email", body.Email)
	rec.Set("password", body.Password)
	rec.Set("passwordConfirm", body.Password)
	rec.Set("name", body.Name)
	rec.Set("role", body.Role)
	rec.Set("allowed_clients", body.AllowedClients)
	if err := app.Save(rec); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, map[string]any{
		"id":              rec.Id,
		"email":           body.Email,
		"name":            body.Name,
		"role":            body.Role,
		"allowed_clients": body.AllowedClients,
	})
}

func handleUpdateUser(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	rec, err := app.FindRecordById("users", e.Request.PathValue("userId"))
	if err != nil {
		return e.JSON(http.StatusNotFound, map[string]string{"error": "user not found"})
	}
	var body struct {
		Role           *string  `json:"role"`
		AllowedClients []string `json:"allowed_clients"`
	}
	if err := json.NewDecoder(e.Request.Body).Decode(&body); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	if body.Role != nil {
		rec.Set("role", *body.Role)
	}
	if body.AllowedClients != nil {
		rec.Set("allowed_clients", body.AllowedClients)
	}
	if err := app.Save(rec); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, map[string]any{
		"id":              rec.Id,
		"email":           rec.GetString("email"),
		"name":            rec.GetString("name"),
		"role":            rec.GetString("role"),
		"allowed_clients": rec.Get("allowed_clients"),
	})
}

func handleDeleteUser(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	if !isAdmin(e.Auth) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "admin role required"})
	}
	userID := e.Request.PathValue("userId")
	if userID == e.Auth.Id {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "cannot delete your own account"})
	}
	rec, err := app.FindRecordById("users", userID)
	if err != nil {
		return e.JSON(http.StatusNotFound, map[string]string{"error": "user not found"})
	}
	if err := app.Delete(rec); err != nil {
		return e.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	return e.JSON(http.StatusOK, map[string]string{"status": "deleted"})
}
