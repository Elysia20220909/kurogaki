package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/config"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

const rotateKeyChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func runSecrets(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: liminwall secrets rotate-key [-key-dir DIR] [-new-key-file FILE] [-dry-run]")
		return 2
	}
	switch args[0] {
	case "rotate-key":
		return runRotateKey(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown secrets subcommand: %s\n", args[0])
		return 2
	}
}

func generateMasterKey() ([]byte, error) {
	buf := make([]byte, 64)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(rotateKeyChars))))
		if err != nil {
			return nil, err
		}
		buf[i] = rotateKeyChars[n.Int64()]
	}
	return buf, nil
}

// writeRotatedKeyFile backs up the existing jwt.key to jwt.key.bak.<timestamp> (0600)
// and atomically writes newKey to keyPath via a temporary file + rename.
func writeRotatedKeyFile(keyPath string, oldKey, newKey []byte) (backupPath string, err error) {
	backupPath = fmt.Sprintf("%s.bak.%s", keyPath, time.Now().UTC().Format("20060102T150405Z"))
	if err := os.WriteFile(backupPath, oldKey, 0o600); err != nil {
		return "", fmt.Errorf("write backup key: %w", err)
	}
	tmpPath := keyPath + ".new"
	if err := os.WriteFile(tmpPath, newKey, 0o600); err != nil {
		return backupPath, fmt.Errorf("write temp key: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		_ = os.Remove(tmpPath)
		return backupPath, fmt.Errorf("replace jwt.key: %w", err)
	}
	return backupPath, nil
}

func runRotateKey(args []string) int {
	fs := flag.NewFlagSet("secrets rotate-key", flag.ContinueOnError)
	keyDirFlag := fs.String("key-dir", "", "directory containing jwt.key (defaults to LIMINWALL_KEY_DIR or executable dir)")
	newKeyFile := fs.String("new-key-file", "", "optional file containing the new master key (>=32 chars); generated if omitted")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := strings.TrimSpace(*keyDirFlag)
	if dir == "" {
		base := config.BaseDir()
		var err error
		dir, err = keyDir(os.Getenv, base, filepath.Join(base, "data"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve key-dir: %v\n", err)
			return 1
		}
	}
	keyPath := filepath.Join(dir, "jwt.key")
	rawOld, err := os.ReadFile(keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read current jwt.key (%s): %v\n", keyPath, err)
		return 1
	}
	oldKey := []byte(strings.TrimSpace(string(rawOld)))
	if len(oldKey) < secretbox.MinMasterLen {
		fmt.Fprintf(os.Stderr, "current jwt.key is shorter than %d bytes\n", secretbox.MinMasterLen)
		return 1
	}

	var newKey []byte
	if path := strings.TrimSpace(*newKeyFile); path != "" {
		rawNew, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read new key file (%s): %v\n", path, err)
			return 1
		}
		newKey = []byte(strings.TrimSpace(string(rawNew)))
	} else {
		newKey, err = generateMasterKey()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate new key: %v\n", err)
			return 1
		}
	}
	if len(newKey) < secretbox.MinMasterLen {
		fmt.Fprintf(os.Stderr, "new master key must be at least %d bytes\n", secretbox.MinMasterLen)
		return 1
	}
	if string(oldKey) == string(newKey) {
		fmt.Fprintln(os.Stderr, "new master key is identical to the current key; aborting")
		return 1
	}

	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintf(os.Stderr, "database config: %v\n", err)
		return 1
	}
	pg, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database: %v\n", err)
		return 1
	}
	defer pg.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := pg.RotateMasterKey(ctx, oldKey, newKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rotate secrets in database (rolled back, jwt.key unchanged): %v\n", err)
		return 1
	}

	backupPath, err := writeRotatedKeyFile(keyPath, oldKey, newKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: DB rotated but updating jwt.key failed (%v). Backup: %s\n", err, backupPath)
		return 1
	}
	fmt.Printf("master key rotated successfully (backup: %s)\n", backupPath)
	fmt.Printf("re-encrypted: profile_keys=%d profile_proxies=%d settings=%d channels=%d mcp=%d tools=%d sources=%d\n",
		res.ProfileKeys, res.ProfileProxies, res.Settings, res.NotificationChannels, res.MCPServers, res.CustomTools, res.SecuritySources)
	return 0
}
