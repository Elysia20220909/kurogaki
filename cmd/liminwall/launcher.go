package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/launcher"
)

// runLauncher implements "liminwall launcher": the dedicated, control-network-only
// container launcher that creates hardened per-task runner containers (#245).
func runLauncher(args []string) int {
	fs := flag.NewFlagSet("launcher", flag.ContinueOnError)
	listen := fs.String("listen", ":8792", "listen address (host:port or unix:///path/to/launcher.sock)")
	dockerSock := fs.String("docker-sock", "/var/run/docker.sock", "Docker Engine UNIX socket path")
	image := fs.String("image", "", "runner container image (or image@sha256:...)")
	sandboxNet := fs.String("sandbox-network", "", "internal:true Docker network name for task runner containers")
	hostData := fs.String("host-data", "", "host path to data/ for bind-mounting tasks/<id>")
	dataDir := fs.String("data", "/app/data", "launcher container path to data/ for Lstat checks")
	hostRuntime := fs.String("host-runtime", "", "host path to per-task token directory")
	runtimeDir := fs.String("runtime-dir", "/run/liminwall-launcher/tokens", "launcher container path to per-task token directory")
	hostSkills := fs.String("host-skills", "", "optional host path to skills/ (:ro)")
	hostICELock := fs.String("host-ice-lock", "", "optional host path to ICE lockdown mirror dir (:ro)")
	proxy := fs.String("proxy", "liminwall:8788", "recording proxy upstream (host:port)")
	socks := fs.String("socks", "liminwall:8789", "SOCKS5 gate upstream (host:port)")
	uid := fs.Int("uid", 1000, "non-root UID for spawned runner containers")
	gid := fs.Int("gid", 1000, "non-root GID for spawned runner containers")
	maxContainers := fs.Int("max-containers", launcher.DefaultMaxContainers, "maximum concurrent task runner containers")
	memMB := fs.Int64("mem-mb", 1024, "memory limit per task runner container in MiB")
	pidsLimit := fs.Int64("pids-limit", launcher.DefaultPidsLimit, "PID limit per task runner container")
	tmpfsSize := fs.String("tmpfs-size", launcher.DefaultTmpfsSize, "tmpfs size limit for /tmp and /home/liminwall")
	ociRuntime := fs.String("runtime", "", "optional Docker OCI runtime name (e.g. runsc)")
	authTokenFile := fs.String("auth-token-file", "", "required path to file containing shared Bearer token for control API")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*authTokenFile) == "" {
		log.Printf("[launcher] -auth-token-file is required (refusing to start unauthenticated control API)")
		return 2
	}
	raw, err := os.ReadFile(*authTokenFile)
	if err != nil {
		log.Printf("[launcher] cannot read -auth-token-file %s: %v", *authTokenFile, err)
		return 1
	}
	authToken := strings.TrimSpace(string(raw))
	if authToken == "" {
		log.Printf("[launcher] -auth-token-file %s is empty", *authTokenFile)
		return 1
	}

	cfg := launcher.Config{
		Image:            *image,
		SandboxNetwork:   *sandboxNet,
		HostDataDir:      *hostData,
		ContainerDataDir: *dataDir,
		HostRuntimeDir:   *hostRuntime,
		RuntimeDir:       *runtimeDir,
		HostSkillsDir:    *hostSkills,
		HostICELockDir:   *hostICELock,
		ProxyUpstream:    *proxy,
		SocksUpstream:    *socks,
		RunnerUID:        *uid,
		RunnerGID:        *gid,
		MaxContainers:    *maxContainers,
		MemoryBytes:      (*memMB) * 1024 * 1024,
		PidsLimit:        *pidsLimit,
		TmpfsSize:        *tmpfsSize,
		Runtime:          *ociRuntime,
		AuthToken:        authToken,
	}
	svc, err := launcher.NewService(cfg, launcher.NewDockerAPIBackend(*dockerSock))
	if err != nil {
		log.Printf("[launcher] invalid configuration: %v", err)
		return 2
	}

	cleanCtx, cancelClean := context.WithTimeout(context.Background(), 20*time.Second)
	removed, err := svc.CleanupOrphans(cleanCtx)
	cancelClean()
	if err != nil {
		log.Printf("[launcher] startup orphan cleanup warning: %v", err)
	} else if removed > 0 {
		log.Printf("[launcher] cleaned up %d orphaned task runner container(s) on startup", removed)
	}

	var ln net.Listener
	if strings.HasPrefix(*listen, "unix://") {
		sockPath := strings.TrimPrefix(*listen, "unix://")
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
		if err == nil {
			_ = os.Chmod(sockPath, 0o600)
		}
	} else {
		ln, err = net.Listen("tcp", *listen)
	}
	if err != nil {
		log.Printf("[launcher] listen %s failed: %v", *listen, err)
		return 1
	}

	srv := &http.Server{
		Handler:           svc.NewHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	log.Printf("[launcher] listening on %s (image=%s sandbox=%s max=%d mem=%dMiB pids=%d auth=%t)",
		*listen, cfg.Image, cfg.SandboxNetwork, cfg.MaxContainers, *memMB, cfg.PidsLimit, cfg.AuthToken != "")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Printf("[launcher] serve error: %v", err)
		return 1
	}
	return 0
}
