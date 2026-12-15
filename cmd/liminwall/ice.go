package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/config"
)

// runICE implements the local `liminwall ice` CLI (RFC 0009):
//   - status   Inspect persistent LEVEL 5 ABSOLUTE ICE lockdown state
//   - lockdown Activate persistent LEVEL 5 ABSOLUTE ICE emergency lockdown on disk
//   - recover  Lift persistent LEVEL 5 ABSOLUTE ICE lockdown with explicit human confirmation
func runICE(args []string) int {
	if len(args) == 0 {
		iceUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "status":
		return runICEStatus(args[1:])
	case "lockdown":
		return runICELockdown(args[1:])
	case "recover":
		return runICERecover(args[1:])
	default:
		iceUsage(os.Stderr)
		return 2
	}
}

func iceUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: liminwall ice <subcommand> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  status   [-key-dir <dir>]")
	fmt.Fprintln(w, "  lockdown [-key-dir <dir>] -reason <reason>")
	fmt.Fprintln(w, "  recover  [-key-dir <dir>] -confirm")
}

func resolveICEKeyDir(flagDir string) (string, error) {
	if flagDir != "" {
		return flagDir, nil
	}
	base := config.BaseDir()
	return keyDir(os.Getenv, base, filepath.Join(base, "data"))
}

func runICEStatus(args []string) int {
	fs := flag.NewFlagSet("ice status", flag.ContinueOnError)
	dirFlag := fs.String("key-dir", "", "directory storing jwt.key and ICE state (default: LIMINWALL_KEY_DIR or base dir)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir, err := resolveICEKeyDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ice status: %v\n", err)
		return 1
	}
	info, exists, err := ice.ReadLockdownFile(dir)
	if err != nil {
		fmt.Printf("level=ABSOLUTE_ICE active=true fail_closed=true dir=%s err=%v\n", dir, err)
		return 0
	}
	if exists && info.Active {
		fmt.Printf("level=ABSOLUTE_ICE active=true dir=%s actor=%s locked_at=%s reason=%q\n", dir, info.Actor, info.LockedAt, info.Reason)
		return 0
	}
	fmt.Printf("level=NORMAL active=false dir=%s\n", dir)
	return 0
}

func runICELockdown(args []string) int {
	fs := flag.NewFlagSet("ice lockdown", flag.ContinueOnError)
	dirFlag := fs.String("key-dir", "", "directory storing jwt.key and ICE state")
	reason := fs.String("reason", "", "reason for emergency lockdown")
	if err := fs.Parse(args); err != nil || *reason == "" {
		return 2
	}
	dir, err := resolveICEKeyDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ice lockdown: %v\n", err)
		return 1
	}
	if err := ice.WriteLockdownFile(dir, *reason, "cli-admin"); err != nil {
		fmt.Fprintf(os.Stderr, "ice lockdown: %v\n", err)
		return 1
	}
	if addr := strings.TrimSpace(os.Getenv(runner.AddrVar)); addr != "" {
		if killed, err := runner.LockdownAll(addr); err != nil {
			fmt.Fprintf(os.Stderr, "ice lockdown: runner sync warning (%s): %v\n", addr, err)
		} else {
			fmt.Printf("runner %s locked down (terminated %d process group(s) and attributed process(es))\n", addr, killed)
		}
	}
	fmt.Printf("ABSOLUTE ICE lockdown activated in %s (restart server if already running to halt tasks immediately, or call POST /api/ice/lockdown)\n", dir)
	return 0
}

func runICERecover(args []string) int {
	fs := flag.NewFlagSet("ice recover", flag.ContinueOnError)
	dirFlag := fs.String("key-dir", "", "directory storing jwt.key and ICE state")
	confirm := fs.Bool("confirm", false, "explicit human confirmation to lift ABSOLUTE ICE lockdown")
	if err := fs.Parse(args); err != nil || !*confirm {
		fmt.Fprintln(os.Stderr, "ice recover: explicit -confirm flag is required")
		return 2
	}
	dir, err := resolveICEKeyDir(*dirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ice recover: %v\n", err)
		return 1
	}
	if err := ice.RemoveLockdownFile(dir); err != nil {
		fmt.Fprintf(os.Stderr, "ice recover: %v\n", err)
		return 1
	}
	if addr := strings.TrimSpace(os.Getenv(runner.AddrVar)); addr != "" {
		if err := runner.Unlock(addr); err != nil {
			fmt.Fprintf(os.Stderr, "ice recover: runner unlock warning (%s): %v\n", addr, err)
		} else {
			fmt.Printf("runner %s unlocked\n", addr)
		}
	}
	fmt.Printf("ABSOLUTE ICE lockdown cleared in %s\n", dir)
	return 0
}
