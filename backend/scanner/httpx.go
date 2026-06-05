package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"log"
	"os/exec"
	"strings"
)

type HttpxResult struct {
	URL        string   `json:"url"`
	Input      string   `json:"input"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Tech       []string `json:"tech"`
}

func RunHttpx(ctx context.Context, targets []string, output chan<- HttpxResult) error {
	if len(targets) == 0 {
		return nil
	}
	input := strings.Join(targets, "\n")
	cmd := exec.CommandContext(ctx, "/usr/local/bin/httpx",
		"-silent", "-sc", "-title", "-tech-detect", "-json")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	stdin.Write([]byte(input))
	stdin.Close()
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			log.Printf("[httpx] %s", sc.Text())
		}
	}()
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		var result HttpxResult
		if err := json.Unmarshal([]byte(line), &result); err == nil {
			output <- result
		}
	}
	return cmd.Wait()
}
