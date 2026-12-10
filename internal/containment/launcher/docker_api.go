package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DockerAPIBackend speaks directly to the local Docker Engine UNIX socket using
// the Go standard library (zero external Docker SDK dependency).
type DockerAPIBackend struct {
	httpClient *http.Client
	apiPrefix  string
}

// NewDockerAPIBackend creates a Docker Engine client targeting socketPath
// (typically /var/run/docker.sock).
func NewDockerAPIBackend(socketPath string) *DockerAPIBackend {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = "/var/run/docker.sock"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &DockerAPIBackend{
		httpClient: &http.Client{Transport: tr, Timeout: 30 * time.Second},
		apiPrefix:  "http://docker/v1.45",
	}
}

func (d *DockerAPIBackend) CreateContainer(ctx context.Context, name string, spec ContainerSpec) (string, error) {
	body, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	u := d.apiPrefix + "/containers/create?name=" + url.QueryEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("docker create failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("docker create returned invalid id")
	}
	return out.ID, nil
}

func (d *DockerAPIBackend) StartContainer(ctx context.Context, id string) error {
	u := d.apiPrefix + "/containers/" + url.PathEscape(id) + "/start"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return fmt.Errorf("docker start failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

func (d *DockerAPIBackend) InspectContainerIP(ctx context.Context, id, network string) (string, error) {
	u := d.apiPrefix + "/containers/" + url.PathEscape(id) + "/json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("docker inspect failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return "", err
	}
	if netInfo, ok := info.NetworkSettings.Networks[network]; ok && netInfo.IPAddress != "" {
		return netInfo.IPAddress, nil
	}
	for _, netInfo := range info.NetworkSettings.Networks {
		if netInfo.IPAddress != "" {
			return netInfo.IPAddress, nil
		}
	}
	return "", fmt.Errorf("no IP address found for container %s on network %s", id, network)
}

func (d *DockerAPIBackend) RemoveContainer(ctx context.Context, id string) error {
	u := d.apiPrefix + "/containers/" + url.PathEscape(id) + "?force=1&v=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return fmt.Errorf("docker remove failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

func (d *DockerAPIBackend) ListManagedContainers(ctx context.Context) ([]ManagedContainer, error) {
	filters, _ := json.Marshal(map[string][]string{
		"label": {
			LabelManaged + "=true",
			LabelRole + "=" + RoleValue,
		},
	})
	u := d.apiPrefix + "/containers/json?all=1&filters=" + url.QueryEscape(string(filters))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker list failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var rows []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	out := make([]ManagedContainer, 0, len(rows))
	for _, r := range rows {
		name := ""
		if len(r.Names) > 0 {
			name = strings.TrimPrefix(r.Names[0], "/")
		}
		out = append(out, ManagedContainer{
			ID:     r.ID,
			Name:   name,
			TaskID: r.Labels[LabelTaskID],
		})
	}
	return out, nil
}
