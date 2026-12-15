package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client talks to the opt-in liminwall launcher HTTP API (TCP on control network or
// UNIX domain socket) from the liminwall server process.
type Client struct {
	baseURL    string
	authToken  string
	httpClient *http.Client
}

// NewClient creates a launcher client. addr may be "http://host:port",
// "host:port", or "unix:///path/to/launcher.sock".
func NewClient(addr, authToken string) (*Client, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, errors.New("launcher: empty addr")
	}
	authToken = strings.TrimSpace(authToken)
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	baseURL := addr
	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		if sockPath == "" {
			return nil, errors.New("launcher: empty unix socket path")
		}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
		}
		baseURL = "http://launcher"
	} else if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		baseURL = "http://" + addr
	}
	baseURL = strings.TrimRight(baseURL, "/")
	return &Client{
		baseURL:    baseURL,
		authToken:  authToken,
		httpClient: &http.Client{Transport: tr, Timeout: 30 * time.Second},
	}, nil
}

// NewClientFromEnv configures a launcher client when LIMINWALL_LAUNCHER_ADDR is
// set. Returns (nil, nil) when per-task containers are not enabled.
func NewClientFromEnv() (*Client, error) {
	addr := strings.TrimSpace(os.Getenv(AddrVar))
	if addr == "" {
		return nil, nil
	}
	token := strings.TrimSpace(os.Getenv(AuthTokenVar))
	if token == "" {
		if path := strings.TrimSpace(os.Getenv(AuthTokenFileVar)); path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("launcher: read %s (%s): %w", AuthTokenFileVar, path, err)
			}
			token = strings.TrimSpace(string(raw))
		}
	}
	return NewClient(addr, token)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp.StatusCode, raw, err
}

// StartTaskRunner ensures the task's dedicated runner container is running.
func (c *Client) StartTaskRunner(ctx context.Context, taskID string) (Endpoint, error) {
	if _, err := ValidateTaskID(taskID); err != nil {
		return Endpoint{}, err
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/tasks/"+taskID+"/start", []byte("{}"))
	if err != nil {
		return Endpoint{}, err
	}
	if status != http.StatusOK {
		return Endpoint{}, fmt.Errorf("launcher start task %s failed (HTTP %d): %s", taskID, status, strings.TrimSpace(string(raw)))
	}
	var ep Endpoint
	if err := json.Unmarshal(raw, &ep); err != nil {
		return Endpoint{}, fmt.Errorf("launcher start task %s invalid response: %w", taskID, err)
	}
	if ep.Addr == "" || ep.Token == "" {
		return Endpoint{}, fmt.Errorf("launcher start task %s returned incomplete endpoint", taskID)
	}
	return ep, nil
}

// StopTaskRunner stops and removes the task's dedicated runner container.
func (c *Client) StopTaskRunner(ctx context.Context, taskID string) error {
	if _, err := ValidateTaskID(taskID); err != nil {
		return err
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/tasks/"+taskID+"/stop", []byte("{}"))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("launcher stop task %s failed (HTTP %d): %s", taskID, status, strings.TrimSpace(string(raw)))
	}
	return nil
}

// ListTaskRunners lists active task runners currently managed by the launcher.
func (c *Client) ListTaskRunners(ctx context.Context) ([]EndpointSummary, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/tasks", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("launcher list failed (HTTP %d): %s", status, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Tasks []EndpointSummary `json:"tasks"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Tasks, nil
}
