package scanner

import (
	"bufio"
	"context"
	"log"
	"os/exec"
)

func RunSubfinder(ctx context.Context, domain string, output chan<- string) error {
	cmd := exec.CommandContext(ctx, "/usr/local/bin/subfinder", "-d", domain, "-silent")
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
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			log.Printf("[subfinder] %s", sc.Text())
		}
	}()
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		output <- sc.Text()
	}
	return cmd.Wait()
}
