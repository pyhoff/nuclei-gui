package clientdb

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const baseDir = "pb_data/clients"

type Target struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	Notes     string `json:"notes"`
	Active    bool   `json:"active"`
	CreatedAt string `json:"created_at"`
}

type Scan struct {
	ID           string `json:"id"`
	Target       string `json:"target"`
	ScanType     string `json:"scan_type"`
	Status       string `json:"status"`
	StartedAt    string `json:"started_at"`
	FinishedAt   string `json:"finished_at"`
	FindingCount int    `json:"finding_count"`
}

type Finding struct {
	ID         string         `json:"id"`
	ScanID     string         `json:"scan_id"`
	Target     string         `json:"target"`
	TemplateID string         `json:"template_id"`
	Name       string         `json:"name"`
	Severity   string         `json:"severity"`
	MatchedAt  string         `json:"matched_at"`
	Raw        map[string]any `json:"raw,omitempty"`
}

type Subdomain struct {
	ID         string `json:"id"`
	ScanID     string `json:"scan_id"`
	Domain     string `json:"domain"`
	Subdomain  string `json:"subdomain"`
	StatusCode string `json:"status_code"`
	Title      string `json:"title"`
	Tech       string `json:"tech"`
}

func Path(clientID string) string {
	return filepath.Join(baseDir, clientID+".db")
}

func Open(clientID string) (*sql.DB, error) {
	if err := os.MkdirAll(baseDir, 0755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", Path(clientID))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.Exec("PRAGMA journal_mode=WAL")
	db.Exec("PRAGMA foreign_keys=ON")
	if err := initSchema(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func Delete(clientID string) error {
	base := Path(clientID)
	os.Remove(base + "-wal")
	os.Remove(base + "-shm")
	return os.Remove(base)
}

func initSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS targets (
			id TEXT PRIMARY KEY,
			domain TEXT NOT NULL UNIQUE,
			notes TEXT DEFAULT '',
			active INTEGER DEFAULT 1,
			created_at TEXT
		);
		CREATE TABLE IF NOT EXISTS scans (
			id TEXT PRIMARY KEY,
			target TEXT NOT NULL,
			scan_type TEXT,
			status TEXT,
			started_at TEXT,
			finished_at TEXT,
			finding_count INTEGER DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS findings (
			id TEXT PRIMARY KEY,
			scan_id TEXT,
			target TEXT,
			template_id TEXT,
			name TEXT,
			severity TEXT,
			matched_at TEXT,
			raw TEXT
		);
		CREATE TABLE IF NOT EXISTS subdomains (
			id TEXT PRIMARY KEY,
			scan_id TEXT,
			domain TEXT,
			subdomain TEXT,
			status_code TEXT DEFAULT '',
			title TEXT DEFAULT '',
			tech TEXT DEFAULT '',
			UNIQUE(domain, subdomain)
		);
	`)
	return err
}

func newID() string { return uuid.New().String() }
func now() string   { return time.Now().UTC().Format(time.RFC3339) }

// --- Targets ---

func AddTarget(db *sql.DB, domain, notes string) (Target, error) {
	t := Target{ID: newID(), Domain: domain, Notes: notes, Active: true, CreatedAt: now()}
	_, err := db.Exec(
		`INSERT OR IGNORE INTO targets(id,domain,notes,active,created_at) VALUES(?,?,?,1,?)`,
		t.ID, t.Domain, t.Notes, t.CreatedAt,
	)
	return t, err
}

func ListTargets(db *sql.DB) ([]Target, error) {
	rows, err := db.Query(`SELECT id,domain,notes,active,created_at FROM targets ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		var active int
		rows.Scan(&t.ID, &t.Domain, &t.Notes, &active, &t.CreatedAt)
		t.Active = active == 1
		out = append(out, t)
	}
	return out, nil
}

func DeleteTarget(db *sql.DB, id string) error {
	_, err := db.Exec(`DELETE FROM targets WHERE id=?`, id)
	return err
}

func ListActiveTargets(db *sql.DB) ([]Target, error) {
	rows, err := db.Query(`SELECT id,domain,notes,active,created_at FROM targets WHERE active=1 ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		var active int
		rows.Scan(&t.ID, &t.Domain, &t.Notes, &active, &t.CreatedAt)
		t.Active = active == 1
		out = append(out, t)
	}
	return out, nil
}

// --- Scans ---

func InsertScan(db *sql.DB, target, scanType string) (Scan, error) {
	s := Scan{ID: newID(), Target: target, ScanType: scanType, Status: "running", StartedAt: now()}
	_, err := db.Exec(
		`INSERT INTO scans(id,target,scan_type,status,started_at) VALUES(?,?,?,?,?)`,
		s.ID, s.Target, s.ScanType, s.Status, s.StartedAt,
	)
	return s, err
}

func FinishScan(db *sql.DB, scanID string, count int) error {
	_, err := db.Exec(
		`UPDATE scans SET status='done', finished_at=?, finding_count=? WHERE id=?`,
		now(), count, scanID,
	)
	return err
}

func ListScans(db *sql.DB) ([]Scan, error) {
	rows, err := db.Query(`SELECT id,target,scan_type,status,started_at,finished_at,finding_count FROM scans ORDER BY started_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		var s Scan
		rows.Scan(&s.ID, &s.Target, &s.ScanType, &s.Status, &s.StartedAt, &s.FinishedAt, &s.FindingCount)
		out = append(out, s)
	}
	return out, nil
}

// --- Findings ---

func SaveFinding(db *sql.DB, scanID, target string, finding map[string]any) error {
	raw, _ := json.Marshal(finding)
	f := Finding{ID: newID(), ScanID: scanID, Target: target}
	if v, ok := finding["template-id"].(string); ok {
		f.TemplateID = v
	}
	if v, ok := finding["matched-at"].(string); ok {
		f.MatchedAt = v
	}
	if info, ok := finding["info"].(map[string]any); ok {
		f.Name, _ = info["name"].(string)
		f.Severity, _ = info["severity"].(string)
	}
	_, err := db.Exec(
		`INSERT INTO findings(id,scan_id,target,template_id,name,severity,matched_at,raw) VALUES(?,?,?,?,?,?,?,?)`,
		f.ID, f.ScanID, f.Target, f.TemplateID, f.Name, f.Severity, f.MatchedAt, string(raw),
	)
	return err
}

func ListFindings(db *sql.DB, scanID string) ([]Finding, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if scanID != "" {
		rows, err = db.Query(
			`SELECT id,scan_id,target,template_id,name,severity,matched_at,raw FROM findings WHERE scan_id=? ORDER BY rowid DESC`,
			scanID,
		)
	} else {
		rows, err = db.Query(
			`SELECT id,scan_id,target,template_id,name,severity,matched_at,raw FROM findings ORDER BY rowid DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var rawStr string
		rows.Scan(&f.ID, &f.ScanID, &f.Target, &f.TemplateID, &f.Name, &f.Severity, &f.MatchedAt, &rawStr)
		json.Unmarshal([]byte(rawStr), &f.Raw)
		out = append(out, f)
	}
	return out, nil
}

// --- Subdomains ---

func UpsertSubdomain(db *sql.DB, scanID, domain, sub, statusCode, title, tech string) error {
	_, err := db.Exec(`
		INSERT INTO subdomains(id,scan_id,domain,subdomain,status_code,title,tech) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(domain,subdomain) DO UPDATE SET
			scan_id=excluded.scan_id,
			status_code=CASE WHEN excluded.status_code!='' THEN excluded.status_code ELSE status_code END,
			title=CASE WHEN excluded.title!='' THEN excluded.title ELSE title END,
			tech=CASE WHEN excluded.tech!='' THEN excluded.tech ELSE tech END
	`, newID(), scanID, domain, sub, statusCode, title, tech)
	return err
}

func ListSubdomains(db *sql.DB, domain string) ([]Subdomain, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if domain != "" {
		rows, err = db.Query(
			`SELECT id,scan_id,domain,subdomain,status_code,title,tech FROM subdomains WHERE domain=? ORDER BY subdomain`,
			domain,
		)
	} else {
		rows, err = db.Query(
			`SELECT id,scan_id,domain,subdomain,status_code,title,tech FROM subdomains ORDER BY domain,subdomain`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subdomain
	for rows.Next() {
		var s Subdomain
		rows.Scan(&s.ID, &s.ScanID, &s.Domain, &s.Subdomain, &s.StatusCode, &s.Title, &s.Tech)
		out = append(out, s)
	}
	return out, nil
}
