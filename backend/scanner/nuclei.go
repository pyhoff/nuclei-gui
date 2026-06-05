package scanner

import (
	"bufio"
	"context"
	"log"
	"os/exec"
	"strings"
)

type NucleiOptions struct {
	Targets    []string
	Templates  []string
	Severity   []string
	OutputFile string
}

func RunNuclei(ctx context.Context, opts NucleiOptions, output chan<- string) error {
	args := []string{"-silent", "-jsonl", "-duc"}

	for _, t := range opts.Targets {
		args = append(args, "-u", t)
	}
	if len(opts.Templates) > 0 {
		args = append(args, "-t", strings.Join(opts.Templates, ","))
	}
	if len(opts.Severity) > 0 {
		args = append(args, "-severity", strings.Join(opts.Severity, ","))
	}
	if opts.OutputFile != "" {
		args = append(args, "-o", opts.OutputFile)
	}

	cmd := exec.CommandContext(ctx, "/usr/local/bin/nuclei", args...)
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
			log.Printf("[nuclei] %s", sc.Text())
		}
	}()
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		output <- sc.Text()
	}
	return cmd.Wait()
}
