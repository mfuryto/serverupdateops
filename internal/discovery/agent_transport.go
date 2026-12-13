package discovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var ErrAgentUnavailable = errors.New("host agent is unavailable or did not authenticate this controller")

type AgentError struct{ Detail string }

func (e AgentError) Error() string { return e.Detail }

// AgentClient uses only the fixed, enrolled RPC command over pinned SSH.
type AgentClient struct {
	SSH                                SSH
	Destination, Bastion, HostKey, Key string
	APTProgress                        func(agentwire.APTStage)
	ImageRunning                       func()
	ImageProgress                      func(agentwire.ImageStage)
}

func (c AgentClient) Call(ctx context.Context, action string, input, output any) error {
	return c.CallTracked(ctx, action, input, output, nil)
}

// CallTracked can durably record the request ID before any remote dispatch.
func (c AgentClient) CallTracked(ctx context.Context, action string, input, output any, record func(string) error) error {
	var payload json.RawMessage
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		payload = data
	}
	id := newAgentToken()
	if record != nil {
		if err := record(id); err != nil {
			return err
		}
	}
	reply, err := c.call(ctx, id, action, payload)
	if err != nil {
		return err
	}
	if reply.State == "running" && c.ImageRunning != nil && (action == "compose-transaction" || action == "docker-transaction") {
		c.ImageRunning()
	}
	var lastStage agentwire.APTStage
	var lastImage agentwire.ImageStage
	reported := false
	for reply.State == "running" {
		if c.APTProgress != nil {
			var stage agentwire.APTStage
			if agentwire.Decode(reply.Data, &stage) != nil || !stage.Valid() {
				stage = lastStage
			}
			if !reported || stage != lastStage {
				c.APTProgress(stage)
				lastStage, reported = stage, true
			}
		}
		if c.ImageProgress != nil && (action == "compose-transaction" || action == "docker-transaction") {
			var stage agentwire.ImageStage
			if agentwire.Decode(reply.Data, &stage) == nil && stage.Valid() && stage != lastImage {
				c.ImageProgress(stage)
				lastImage = stage
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		data, _ := json.Marshal(id)
		reply, err = c.call(ctx, newAgentToken(), "status", data)
		if err != nil {
			return err
		}
	}
	if reply.State != "ok" {
		if len(reply.Data) != 0 && output != nil && reply.Detail != "" {
			if err := agentwire.Decode(reply.Data, output); err != nil {
				return errors.Join(AgentError{reply.Detail}, err)
			}
		}
		if reply.Detail != "" {
			return AgentError{reply.Detail}
		}
		return ErrAgentUnavailable
	}
	return agentwire.Decode(reply.Data, output)
}

func (c AgentClient) JobStatus(ctx context.Context, id string) (agentwire.Response, error) {
	if !agentwire.Token(id) {
		return agentwire.Response{}, agentwire.ErrRequest
	}
	data, _ := json.Marshal(id)
	return c.call(ctx, newAgentToken(), "status", data)
}

func newAgentToken() string {
	var token [32]byte
	rand.Read(token[:])
	return hex.EncodeToString(token[:])
}

func (c AgentClient) call(ctx context.Context, id, action string, data json.RawMessage) (agentwire.Response, error) {
	if rolloutwire.ValidateHostKey(c.HostKey) != nil {
		return agentwire.Response{}, ErrAgentUnavailable
	}
	req, err := agentwire.Sign(c.Key, agentwire.Request{Version: 1, ID: id, At: time.Now().UTC(), Action: action, Data: data})
	if err != nil {
		return agentwire.Response{}, err
	}
	input, err := json.Marshal(req)
	if err != nil {
		return agentwire.Response{}, err
	}
	s := c.SSH
	s.hostKey, s.timeout = c.HostKey, 45*time.Second
	command := "exec /usr/bin/sudo -n -k -u root -- " + agentwire.Path + " agent-rpc"
	if target.ExplicitRoot(c.Destination) {
		command = `[ "$(id -u)" -eq 0 ] && exec ` + agentwire.Path + " agent-rpc"
	}
	output, err := s.runBounded(ctx, c.Destination, c.Bastion, command, string(input), agentwire.MaxMessage)
	if err != nil {
		return agentwire.Response{}, errors.Join(ErrAgentUnavailable, err)
	}
	var reply agentwire.Response
	if agentwire.Decode([]byte(output), &reply) != nil {
		return reply, ErrAgentUnavailable
	}
	return reply, nil
}

type AgentComposeFiles struct {
	Directory string
	Files     []string
}

type AgentDockerInventory struct {
	DockerSnapshot
	ComposePaths map[string]AgentComposeFiles `json:"compose_paths,omitempty"`
}

func (result AgentDockerInventory) snapshot() DockerSnapshot {
	for i := range result.Containers {
		container := &result.Containers[i]
		paths := result.ComposePaths[container.ID]
		container.ComposeDirectory = paths.Directory
		container.ComposeFiles = normalizeComposeFileLabels(paths.Directory, strings.Join(paths.Files, ","))
	}
	return result.DockerSnapshot
}

func (c AgentClient) ListAPTUpdates(ctx context.Context, destination, bastion string) (APTUpdatesSnapshot, error) {
	if destination != c.Destination || bastion != c.Bastion || rolloutwire.ValidateHostKey(c.HostKey) != nil {
		return APTUpdatesSnapshot{}, ErrAgentUnavailable
	}
	ssh := c.SSH
	ssh.hostKey = c.HostKey
	return ssh.ListAPTUpdates(ctx, destination, bastion)
}

func (c AgentClient) InspectDocker(ctx context.Context, _, _ string) (DockerSnapshot, error) {
	var result AgentDockerInventory
	err := c.Call(ctx, "docker-inventory-v3", nil, &result)
	var agentErr AgentError
	if errors.As(err, &agentErr) && agentErr.Detail == agentwire.ErrRequest.Error() {
		err = c.Call(ctx, "docker-inventory-v2", nil, &result)
	}
	if errors.As(err, &agentErr) && agentErr.Detail == agentwire.ErrRequest.Error() {
		err = c.Call(ctx, "docker-inventory", nil, &result.DockerSnapshot)
		return result.DockerSnapshot, err
	}
	if err != nil {
		return DockerSnapshot{}, err
	}
	return result.snapshot(), nil
}

func (c AgentClient) InspectDockerPinned(ctx context.Context, _, _, key string) (DockerSnapshot, error) {
	if key != c.HostKey {
		return DockerSnapshot{}, ErrKeyChanged
	}
	return c.InspectDocker(ctx, "", "")
}

func (c AgentClient) RunDockerUpdate(ctx context.Context, _, _, key string, request DockerUpdateRequest) (DockerUpdateRuntime, error) {
	if key != c.HostKey {
		return DockerUpdateRuntime{}, ErrKeyChanged
	}
	var result DockerUpdateRuntime
	err := c.Call(ctx, "docker-transaction", request, &result)
	return result, err
}

func (c AgentClient) InspectComposeFiles(ctx context.Context, _, _, directory string, files []string) (ComposeFiles, error) {
	var result ComposeFiles
	err := c.Call(ctx, "compose-files", AgentComposeFiles{directory, files}, &result)
	return result, err
}

func (c AgentClient) InspectComposeModel(ctx context.Context, _, _ string, request ComposeTransaction) (string, error) {
	var result string
	err := c.Call(ctx, "compose-model", request, &result)
	return result, err
}

func (c AgentClient) RunComposeTransaction(ctx context.Context, _, _ string, request ComposeTransaction) (ComposeRuntime, error) {
	var result ComposeRuntime
	err := c.Call(ctx, "compose-transaction", request, &result)
	return result, err
}

// LocalAgentDocker reuses the validated Docker and Compose operations in the
// host agent. It never accepts a script from the request.
func LocalAgentDocker() SSH { return SSH{agentLocal: true} }

type imageProgressKey struct{}

// WithAgentImageProgress reports fixed image phases from the local worker.
func WithAgentImageProgress(ctx context.Context, report func(agentwire.ImageStage)) context.Context {
	return context.WithValue(ctx, imageProgressKey{}, report)
}

type imageProgressWriter struct {
	report func(agentwire.ImageStage)
	line   [96]byte
	used   int
}

func (w *imageProgressWriter) Write(data []byte) (int, error) {
	for _, value := range data {
		if value == '\n' {
			if w.used <= len(w.line) {
				stage, ok := strings.CutPrefix(string(w.line[:w.used]), "serverupdateops-image-stage-v1 ")
				if ok && agentwire.ImageStage(stage).Valid() {
					w.report(agentwire.ImageStage(stage))
				}
			}
			w.used = 0
		} else if w.used < len(w.line) {
			w.line[w.used] = value
			w.used++
		} else {
			w.used = len(w.line) + 1
		}
	}
	return len(data), nil
}

func (s SSH) runOnAgent(ctx context.Context, script string, input string, limit int) (string, error) {
	if os.Geteuid() != 0 {
		return "", ErrAgentUnavailable
	}
	switch script {
	case dockerCommand, dockerUpdateCommand, composeFilesCommand, composeTransactionCommand, candidateCommand:
	default:
		return "", ErrAgentUnavailable
	}
	if s.timeout == 0 {
		s.timeout = 40 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	script = strings.Replace(script, `[ "$(id -u)" -gt 0 ] || exit 1`, ":", 1)
	script = strings.Replace(script, `[ "$uid" -gt 0 ] || exit 1`, ":", 1)
	script = strings.Replace(script, `[ "$uid" -gt 0 ]`, ":", 1)
	script = strings.Replace(script, "/tmp/serverupdateops-", agentwire.State+"/", 1)
	script = strings.ReplaceAll(script, "docker --config /proc/self/fd --host", "docker --host")
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Env = []string{"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	cmd.Stderr = io.Discard
	if report, ok := ctx.Value(imageProgressKey{}).(func(agentwire.ImageStage)); ok {
		cmd.Stderr = &imageProgressWriter{report: report}
	}
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	output := limitedBuffer{overflow: cancel, limit: limit}
	cmd.Stdout = &output
	if cmd.Run() != nil || output.exceeded {
		return "", ErrTransport
	}
	return output.buffer.String(), nil
}
