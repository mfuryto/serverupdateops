// Package hostagent runs explicitly authorized maintenance on one server.
package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

const latest = "current.json"

type job struct {
	Request  agentwire.Request  `json:"request"`
	Response agentwire.Response `json:"response"`
	Started  time.Time          `json:"started"`
}

func Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return agentwire.ErrRequest
	}
	store := local.Store(agentwire.State)
	var key string
	if err := store.WithLock(true, func(tx local.Tx) error {
		raw, err := tx.Read("controller.key")
		key = string(raw)
		return err
	}); err != nil {
		return agentwire.ErrRequest
	}
	raw, err := io.ReadAll(io.LimitReader(in, agentwire.MaxMessage+1))
	var envelope agentwire.Envelope
	if err != nil || len(raw) > agentwire.MaxMessage || agentwire.Decode(raw, &envelope) != nil {
		return agentwire.ErrRequest
	}
	request, err := agentwire.Open(key, envelope, time.Now())
	if err != nil {
		return err
	}
	response := dispatch(ctx, store, request)
	return json.NewEncoder(out).Encode(response)
}

func dispatch(ctx context.Context, store local.Store, req agentwire.Request) agentwire.Response {
	switch req.Action {
	case "status":
		var id string
		if agentwire.Decode(req.Data, &id) != nil || !agentwire.Token(id) {
			return failure("Invalid job reference")
		}
		return status(store, id)
	case "latest":
		var id string
		err := store.WithLock(false, func(tx local.Tx) error {
			raw, err := tx.Read(latest)
			if err != nil {
				return err
			}
			return agentwire.Decode(raw, &id)
		})
		if errors.Is(err, os.ErrNotExist) {
			return success(nil)
		}
		if err != nil || !agentwire.Token(id) {
			return failure("Agent job history is unavailable")
		}
		result := status(store, id)
		return success(struct {
			ID     string             `json:"id"`
			Result agentwire.Response `json:"result"`
		}{id, result})
	}
	mutate, err := requestKind(req)
	if err != nil {
		return failure(err.Error())
	}
	if !mutate {
		return execute(ctx, req, func(agentwire.APTStage) {})
	}
	record := job{Request: req, Response: agentwire.Response{State: "running"}, Started: time.Now().UTC()}
	start := false
	err = store.WithLock(false, func(tx local.Tx) error {
		existing, err := readJob(tx, req.ID)
		if err == nil {
			record = existing
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		data, err := tx.Read(latest)
		if err == nil {
			var id string
			if agentwire.Decode(data, &id) != nil || !agentwire.Token(id) {
				return agentwire.ErrRequest
			}
			current, err := readJob(tx, id)
			if err != nil {
				return err
			}
			if current.Response.State == "running" {
				return local.ErrLocked
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Order writes so a recorded request cannot be retried after a partial launch.
		if err := writeJob(tx, record); err != nil {
			return err
		}
		ref, _ := json.Marshal(req.ID)
		if err := tx.Replace(latest, ref); err != nil {
			return err
		}
		start = true
		return nil
	})
	if errors.Is(err, local.ErrLocked) {
		return failure("Another update is running or its outcome is unresolved on this server")
	}
	if err != nil {
		return failure("Agent could not record update intent")
	}
	if start {
		launch := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--unit=serverupdateops-"+req.ID,
			"--property=Type=exec", "--property=RuntimeMaxSec=30min", agentwire.Path, "agent-worker", req.ID)
		launch.Env = systemEnv
		if err := launch.Run(); err != nil {
			// The manager may have accepted the unit before the connection failed.
			return failure("Agent launch could not be confirmed. Check the last agent update before retrying")
		}
	}
	return record.Response
}

func Worker(ctx context.Context, id string) error {
	if os.Geteuid() != 0 || !agentwire.Token(id) {
		return agentwire.ErrRequest
	}
	return runWorker(ctx, local.Store(agentwire.State), id)
}

func runWorker(ctx context.Context, store local.Store, id string) error {
	var record job
	if err := store.WithLock(false, func(tx local.Tx) error {
		var err error
		record, err = readJob(tx, id)
		return err
	}); err != nil {
		return err
	}
	if record.Response.State != "running" {
		return agentwire.ErrRequest
	}
	// A new job can be accepted just after the previous receipt is saved,
	// while its worker is still releasing this lock. Wait for the handoff.
	return local.Store(filepath.Join(string(store), "worker")).WithLock(true, func(local.Tx) error {
		if err := store.WithLock(false, func(tx local.Tx) error {
			var err error
			record, err = readJob(tx, id)
			return err
		}); err != nil || record.Response.State != "running" {
			return agentwire.ErrRequest
		}
		ctx, cancel := context.WithTimeout(ctx, 26*time.Minute)
		defer cancel()
		saveStage := func(stage any) {
			data, _ := json.Marshal(stage)
			record.Response.Data = data
			// A status write must not interrupt authorized maintenance.
			_ = store.WithLock(false, func(tx local.Tx) error { return writeJob(tx, record) })
		}
		ctx = discovery.WithAgentImageProgress(ctx, func(stage agentwire.ImageStage) { saveStage(stage) })
		record.Response = execute(ctx, record.Request, func(stage agentwire.APTStage) { saveStage(stage) })
		return store.WithLock(false, func(tx local.Tx) error { return writeJob(tx, record) })
	})
}

func status(store local.Store, id string) agentwire.Response {
	var record job
	err := store.WithLock(false, func(tx local.Tx) error {
		var err error
		record, err = readJob(tx, id)
		return err
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return failure("Agent job was not found")
		}
		return failure("The recorded agent job could not be read")
	}
	if record.Response.State == "running" && time.Since(record.Started) > 45*time.Second {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=LoadState,ActiveState", "serverupdateops-"+id+".service")
		command.Env = systemEnv
		value, err := command.Output()
		if workerStopped(string(value), err) {
			// Read again after the unit exits to avoid racing its final receipt.
			_ = store.WithLock(false, func(tx local.Tx) error {
				var err error
				record, err = readJob(tx, id)
				return err
			})
			if record.Response.State == "running" {
				return failure(agentwire.JobInterrupted)
			}
		}
	}
	return record.Response
}

func workerStopped(properties string, err error) bool {
	var load, active string
	for line := range strings.SplitSeq(properties, "\n") {
		switch name, value, _ := strings.Cut(line, "="); name {
		case "LoadState":
			load = value
		case "ActiveState":
			active = value
		}
	}
	// Collected transient units can return explicit absence and a nonzero exit.
	return (load == "not-found" && (active == "inactive" || active == "")) ||
		(err == nil && (active == "inactive" || active == "failed"))
}

func readJob(tx local.Tx, id string) (job, error) {
	var record job
	data, err := tx.ReadLimit(id+".json", agentwire.MaxMessage)
	if err != nil {
		return record, err
	}
	if agentwire.Decode(data, &record) != nil || record.Request.ID != id {
		return record, agentwire.ErrRequest
	}
	return record, nil
}

func writeJob(tx local.Tx, record job) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return tx.ReplaceLimit(record.Request.ID+".json", data, agentwire.MaxMessage)
}

func success(value any) agentwire.Response {
	data, err := json.Marshal(value)
	if err != nil || len(data) > agentwire.MaxMessage/2 {
		return failure("Agent response exceeds its limit")
	}
	return agentwire.Response{State: "ok", Data: data}
}

func failure(detail string) agentwire.Response {
	return agentwire.Response{State: "failed", Detail: detail}
}

func requestKind(req agentwire.Request) (bool, error) {
	switch req.Action {
	case "ping", "docker-inventory", "docker-inventory-v2", "docker-inventory-v3":
		return false, nil
	case "apt-refresh", "apt-upgrade", agentwire.APTUpgradeGroup, agentwire.APTUpgradeSelected, agentwire.APTUpgradeOverridePhasing:
		return true, nil
	case "compose-model", "compose-files":
		return false, nil
	case "docker-transaction":
		var operation discovery.DockerUpdateRequest
		if agentwire.Decode(req.Data, &operation) != nil {
			return false, agentwire.ErrRequest
		}
		return operation.Operation == "apply", nil
	case "compose-transaction":
		var operation discovery.ComposeTransaction
		if agentwire.Decode(req.Data, &operation) != nil {
			return false, agentwire.ErrRequest
		}
		return operation.Operation == "apply" || operation.Operation == "rollback", nil
	default:
		return false, agentwire.ErrRequest
	}
}

func execute(ctx context.Context, req agentwire.Request, report func(agentwire.APTStage)) agentwire.Response {
	transport := discovery.LocalAgentDocker()
	var result any
	var err error
	switch req.Action {
	case "ping":
		return success(agentwire.ProtocolV13)
	case "apt-refresh", "apt-upgrade":
		result, err = runAPTWorkflow(ctx, req.Action == "apt-upgrade", nil, false, nil, report)
	case agentwire.APTUpgradeSelected, agentwire.APTUpgradeOverridePhasing:
		var selected []agentwire.APTSelection
		if len(req.Data) > agentwire.MaxAPTSelectionBytes || agentwire.Decode(req.Data, &selected) != nil || !validSelection(selected) {
			return failure(agentwire.ErrRequest.Error())
		}
		result, err = runAPTWorkflow(ctx, true, selected, req.Action == agentwire.APTUpgradeOverridePhasing, nil, report)
	case agentwire.APTUpgradeGroup:
		var group agentwire.APTGroup
		if len(req.Data) > agentwire.MaxAPTSelectionBytes || agentwire.Decode(req.Data, &group) != nil ||
			!validSelection(group.Selected) || (len(group.Additional) > 0 && (!group.Reviewed || !validSelection(group.Additional))) ||
			(len(group.NewDependencies) > 0 && (!group.Reviewed || !validSelection(group.NewDependencies))) {
			return failure(agentwire.ErrRequest.Error())
		}
		result, err = runAPTWorkflow(ctx, true, group.Selected, group.OverridePhasing, &group, report)
	case "docker-inventory":
		snapshot, inspectErr := transport.InspectDocker(ctx, "", "")
		for i := range snapshot.Containers {
			snapshot.Containers[i].ManifestDigest = ""
		}
		result, err = snapshot, inspectErr
	case "docker-inventory-v2", "docker-inventory-v3":
		snapshot, inspectErr := transport.InspectDocker(ctx, "", "")
		if inspectErr != nil {
			return failure(inspectErr.Error())
		}
		inventory := discovery.AgentDockerInventory{DockerSnapshot: snapshot, ComposePaths: make(map[string]discovery.AgentComposeFiles)}
		for i, container := range snapshot.Containers {
			if req.Action == "docker-inventory-v2" {
				inventory.Containers[i].ManifestDigest = ""
			}
			files := strings.Split(container.ComposeFiles, ",")
			if container.ComposeProject != "" && container.ComposeDirectory != "" {
				inventory.ComposePaths[container.ID] = discovery.AgentComposeFiles{Directory: container.ComposeDirectory, Files: files}
			}
		}
		result = inventory
	case "docker-transaction":
		var change discovery.DockerUpdateRequest
		if agentwire.Decode(req.Data, &change) != nil {
			return failure(agentwire.ErrRequest.Error())
		}
		result, err = transport.RunDockerUpdate(ctx, "", "", "", change)
	case "compose-files":
		var files discovery.AgentComposeFiles
		if agentwire.Decode(req.Data, &files) != nil {
			return failure(agentwire.ErrRequest.Error())
		}
		if err := checkComposeTrust(files.Directory, files.Files); err != nil {
			return failure(err.Error())
		}
		result, err = transport.InspectComposeFiles(ctx, "", "", files.Directory, files.Files)
	case "compose-model", "compose-transaction":
		var change discovery.ComposeTransaction
		if agentwire.Decode(req.Data, &change) != nil {
			return failure(agentwire.ErrRequest.Error())
		}
		names := make([]string, 0, len(change.Files.Files))
		for _, file := range change.Files.Files {
			names = append(names, file.Path)
		}
		if err := checkComposeTrust(change.Files.Directory, names); err != nil {
			return failure(err.Error())
		}
		if req.Action == "compose-model" {
			result, err = transport.InspectComposeModel(ctx, "", "", change)
		} else {
			result, err = transport.RunComposeTransaction(ctx, "", "", change)
		}
	default:
		return failure(agentwire.ErrRequest.Error())
	}
	if err != nil {
		reply := failure(err.Error())
		if apt, ok := result.(aptResult); ok && apt.State == "blocked_scope" {
			reply.Data = success(apt).Data
		}
		return reply
	}
	return success(result)
}

func checkComposeTrust(directory string, files []string) error {
	if !discovery.ValidComposePaths(directory, files) || filepath.Clean(directory) != directory {
		return errors.New("Compose needs canonical paths for project files inside the project directory")
	}
	envFile := filepath.Join(directory, ".env")
	for _, file := range append(append([]string(nil), files...), envFile) {
		if filepath.Clean(file) != file {
			return fmt.Errorf("Compose project file %s must use a canonical path", file)
		}
		entry, err := os.Lstat(file)
		if file == envFile && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Mode().IsRegular() {
			return fmt.Errorf("Compose project file %s must exist as a regular file. Symlinks are blocked", file)
		}
		if !rootProtected(entry) {
			return fmt.Errorf("Compose project file %s must be owned by root and writable only by root", file)
		}
		for dir := filepath.Dir(file); dir != "/"; dir = filepath.Dir(dir) {
			entry, err := os.Lstat(dir)
			if err != nil || !entry.IsDir() || !rootProtected(entry) {
				return fmt.Errorf("Compose directory %s must be a real directory owned by root, without group or world write access", dir)
			}
		}
	}
	return nil
}

func rootProtected(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0o022 == 0
}
