package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"nuclei-gui/scanner"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

var app *pocketbase.PocketBase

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

		se.Router.POST("/api/scan/subfinder", handleSubfinder)
		se.Router.POST("/api/scan/nuclei", handleNuclei)
		se.Router.POST("/api/scan/full", handleFullScan)
		se.Router.POST("/api/scan/all-targets", handleScanAllTargets)

		if err := setupCollections(app); err != nil {
			log.Printf("collection setup error: %v", err)
		}

		log.Println("Nuclei GUI ready")
		return se.Next()
	})

	if err := app.Start(); err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
}

func setupCollections(app *pocketbase.PocketBase) error {
	collections := []struct {
		name   string
		fields []map[string]any
	}{
		{
			name: "targets",
			fields: []map[string]any{
				{"name": "domain", "type": "text", "required": true},
				{"name": "notes", "type": "text"},
				{"name": "active", "type": "bool"},
			},
		},
		{
			name: "scans",
			fields: []map[string]any{
				{"name": "target", "type": "text", "required": true},
				{"name": "scan_type", "type": "text"},
				{"name": "status", "type": "text"},
				{"name": "started_at", "type": "date"},
				{"name": "finished_at", "type": "date"},
				{"name": "finding_count", "type": "number"},
			},
		},
		{
			name: "findings",
			fields: []map[string]any{
				{"name": "scan_id", "type": "text"},
				{"name": "target", "type": "text"},
				{"name": "template_id", "type": "text"},
				{"name": "name", "type": "text"},
				{"name": "severity", "type": "text"},
				{"name": "matched_at", "type": "text"},
				{"name": "raw", "type": "json"},
			},
		},
		{
			name: "subdomains",
			fields: []map[string]any{
				{"name": "scan_id", "type": "text"},
				{"name": "domain", "type": "text"},
				{"name": "subdomain", "type": "text"},
				{"name": "status_code", "type": "text"},
				{"name": "title", "type": "text"},
				{"name": "tech", "type": "text"},
			},
		},
	}

	for _, c := range collections {
		existing, _ := app.FindCollectionByNameOrId(c.name)
		emptyRule := ""
		if existing != nil {
			existing.ListRule = &emptyRule
			existing.ViewRule = &emptyRule
			existing.CreateRule = &emptyRule
			existing.UpdateRule = &emptyRule
			existing.DeleteRule = &emptyRule
			app.Save(existing)
			continue
		}
		col := core.NewBaseCollection(c.name)
		col.ListRule = &emptyRule
		col.ViewRule = &emptyRule
		col.CreateRule = &emptyRule
		col.UpdateRule = &emptyRule
		col.DeleteRule = &emptyRule
		for _, f := range c.fields {
			switch f["type"] {
			case "text":
				field := &core.TextField{Name: f["name"].(string)}
				if req, ok := f["required"].(bool); ok {
					field.Required = req
				}
				col.Fields.Add(field)
			case "bool":
				col.Fields.Add(&core.BoolField{Name: f["name"].(string)})
			case "number":
				col.Fields.Add(&core.NumberField{Name: f["name"].(string)})
			case "date":
				col.Fields.Add(&core.DateField{Name: f["name"].(string)})
			case "json":
				col.Fields.Add(&core.JSONField{Name: f["name"].(string)})
			}
		}
		if err := app.Save(col); err != nil {
			log.Printf("failed to create collection %s: %v", c.name, err)
		} else {
			log.Printf("created collection: %s", c.name)
		}
	}
	return nil
}

// upsertSubdomain updates the row for (domain, subdomain) if it exists,
// otherwise inserts a new one. This prevents duplicates across repeated scans.
func upsertSubdomain(scanID, domain, sub, statusCode, title, tech string) {
	var row struct {
		ID string `db:"id"`
	}
	app.DB().NewQuery(
		"SELECT id FROM subdomains WHERE domain={:d} AND subdomain={:s} LIMIT 1",
	).Bind(dbx.Params{"d": domain, "s": sub}).One(&row)
	existingID := row.ID

	var rec *core.Record
	if existingID != "" {
		rec, _ = app.FindRecordById("subdomains", existingID)
	}
	if rec == nil {
		rec = core.NewRecord(mustGetCollection("subdomains"))
		rec.Set("domain", domain)
		rec.Set("subdomain", sub)
	}
	rec.Set("scan_id", scanID)
	if statusCode != "" {
		rec.Set("status_code", statusCode)
	}
	if title != "" {
		rec.Set("title", title)
	}
	if tech != "" {
		rec.Set("tech", tech)
	}
	if err := app.Save(rec); err != nil {
		log.Printf("upsertSubdomain(%s/%s): %v", domain, sub, err)
	}
}

func handleSubfinder(e *core.RequestEvent) error {
	var req ScanRequest
	if err := json.NewDecoder(e.Request.Body).Decode(&req); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}

	scanRec := core.NewRecord(mustGetCollection("scans"))
	scanRec.Set("target", req.Domain)
	scanRec.Set("scan_type", "subfinder")
	scanRec.Set("status", "running")
	scanRec.Set("started_at", types.NowDateTime())
	app.Save(scanRec)

	subdomains := []string{}
	subOutput := make(chan string, 100)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range subOutput {
			if line != "" {
				subdomains = append(subdomains, line)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if err := scanner.RunSubfinder(ctx, req.Domain, subOutput); err != nil {
		log.Printf("subfinder error for %s: %v", req.Domain, err)
	}
	close(subOutput)
	wg.Wait()

	// Upsert each subdomain — inserts on first scan, updates on subsequent ones.
	for _, sub := range subdomains {
		upsertSubdomain(scanRec.Id, req.Domain, sub, "", "", "")
	}

	// Enrich with httpx data (status code, title, tech).
	httpxOut := make(chan scanner.HttpxResult, 100)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for r := range httpxOut {
			if r.Input == "" {
				continue
			}
			upsertSubdomain(scanRec.Id, req.Domain, r.Input,
				fmt.Sprintf("%d", r.StatusCode), r.Title, strings.Join(r.Tech, ", "))
		}
	}()
	if err := scanner.RunHttpx(ctx, subdomains, httpxOut); err != nil {
		log.Printf("httpx error for %s: %v", req.Domain, err)
	}
	close(httpxOut)
	wg.Wait()

	scanRec.Set("status", "done")
	scanRec.Set("finished_at", types.NowDateTime())
	scanRec.Set("finding_count", len(subdomains))
	app.Save(scanRec)

	return e.JSON(http.StatusOK, map[string]any{
		"scan_id": scanRec.Id,
		"count":   len(subdomains),
		"results": subdomains,
	})
}

func handleNuclei(e *core.RequestEvent) error {
	var req ScanRequest
	if err := json.NewDecoder(e.Request.Body).Decode(&req); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	if len(req.Targets) == 0 {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "no targets provided"})
	}

	scanRec := core.NewRecord(mustGetCollection("scans"))
	scanRec.Set("target", req.Targets[0])
	scanRec.Set("scan_type", "nuclei")
	scanRec.Set("status", "running")
	scanRec.Set("started_at", types.NowDateTime())
	app.Save(scanRec)

	output := make(chan string, 100)
	findings := []map[string]any{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range output {
			var finding map[string]any
			if err := json.Unmarshal([]byte(line), &finding); err == nil {
				findings = append(findings, finding)
				saveFinding(scanRec.Id, req.Targets[0], finding)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	opts := scanner.NucleiOptions{
		Targets:   req.Targets,
		Templates: req.Templates,
		Severity:  req.Severity,
	}

	if err := scanner.RunNuclei(ctx, opts, output); err != nil {
		log.Printf("nuclei error: %v", err)
	}
	close(output)
	wg.Wait()

	scanRec.Set("status", "done")
	scanRec.Set("finished_at", types.NowDateTime())
	scanRec.Set("finding_count", len(findings))
	app.Save(scanRec)

	return e.JSON(http.StatusOK, map[string]any{
		"scan_id":  scanRec.Id,
		"count":    len(findings),
		"findings": findings,
	})
}

func handleFullScan(e *core.RequestEvent) error {
	var req ScanRequest
	if err := json.NewDecoder(e.Request.Body).Decode(&req); err != nil {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	if req.Domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "domain is required"})
	}
	severity := req.Severity
	if len(severity) == 0 {
		severity = []string{"critical", "high", "medium", "low", "info"}
	}
	go runFullScanForDomain(req.Domain, severity)
	return e.JSON(http.StatusOK, map[string]string{"status": "scan started", "domain": req.Domain})
}

func handleScanAllTargets(e *core.RequestEvent) error {
	var req ScanRequest
	// Severity can be overridden via the request body; fall back to all severities.
	json.NewDecoder(e.Request.Body).Decode(&req)
	if len(req.Severity) == 0 {
		req.Severity = []string{"critical", "high", "medium", "low", "info"}
	}

	targets, err := app.FindRecordsByFilter("targets", "active = true", "+created", 500, 0)
	if err != nil || len(targets) == 0 {
		return e.JSON(http.StatusOK, map[string]string{"status": "no active targets found"})
	}

	domains := make([]string, 0, len(targets))
	for _, t := range targets {
		if d := t.GetString("domain"); d != "" {
			domains = append(domains, d)
		}
	}

	go func() {
		log.Printf("[all-targets] starting full scan on %d domains sequentially", len(domains))
		for i, domain := range domains {
			log.Printf("[all-targets] scanning %d/%d: %s", i+1, len(domains), domain)
			runFullScanForDomain(domain, req.Severity)
		}
		log.Printf("[all-targets] all %d domains complete", len(domains))
	}()

	return e.JSON(http.StatusOK, map[string]any{
		"status":  "scanning all targets",
		"count":   len(domains),
		"domains": domains,
	})
}

// runFullScanForDomain is the shared logic for a single full scan run.
// It is identical to handleFullScan's goroutine but callable directly.
func runFullScanForDomain(domain string, severity []string) {
	ctx := context.Background()

	scanRec := core.NewRecord(mustGetCollection("scans"))
	scanRec.Set("target", domain)
	scanRec.Set("scan_type", "full")
	scanRec.Set("status", "running")
	scanRec.Set("started_at", types.NowDateTime())
	app.Save(scanRec)

	var wg sync.WaitGroup

	subOutput := make(chan string, 100)
	subdomains := []string{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for line := range subOutput {
			if line != "" {
				subdomains = append(subdomains, line)
			}
		}
	}()
	if err := scanner.RunSubfinder(ctx, domain, subOutput); err != nil {
		log.Printf("[full:%s] subfinder error: %v", domain, err)
	}
	close(subOutput)
	wg.Wait()
	log.Printf("[full:%s] subfinder found %d subdomains", domain, len(subdomains))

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
			upsertSubdomain(scanRec.Id, domain, sub,
				fmt.Sprintf("%d", r.StatusCode), r.Title, strings.Join(r.Tech, ", "))
		}
	}()
	if err := scanner.RunHttpx(ctx, probeTargets, httpxOut); err != nil {
		log.Printf("[full:%s] httpx error: %v", domain, err)
	}
	close(httpxOut)
	wg.Wait()
	log.Printf("[full:%s] httpx found %d live hosts", domain, len(liveHosts))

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
			var finding map[string]any
			if err := json.Unmarshal([]byte(line), &finding); err == nil {
				saveFinding(scanRec.Id, domain, finding)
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
	log.Printf("[full:%s] nuclei found %d findings", domain, count)

	scanRec.Set("status", "done")
	scanRec.Set("finished_at", types.NowDateTime())
	scanRec.Set("finding_count", count)
	app.Save(scanRec)
}

func saveFinding(scanID, target string, finding map[string]any) {
	col := mustGetCollection("findings")
	rec := core.NewRecord(col)
	rec.Set("scan_id", scanID)
	rec.Set("target", target)
	if v, ok := finding["template-id"]; ok {
		rec.Set("template_id", v)
	}
	if v, ok := finding["info"]; ok {
		if info, ok := v.(map[string]any); ok {
			rec.Set("name", info["name"])
			rec.Set("severity", info["severity"])
		}
	}
	if v, ok := finding["matched-at"]; ok {
		rec.Set("matched_at", v)
	}
	rec.Set("raw", finding)
	app.Save(rec)
}

func mustGetCollection(name string) *core.Collection {
	col, err := app.FindCollectionByNameOrId(name)
	if err != nil {
		log.Fatalf("collection %s not found: %v", name, err)
	}
	return col
}
