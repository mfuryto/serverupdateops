package discovery

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"
)

const composeFilesCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
[ "$(id -u)" -gt 0 ] || exit 1
set -e
IFS= read -r requested
directory=$(realpath -e -- "$requested")
[ -d "$directory" ] && [ "$directory" != / ] || exit 1
printf 'serverupdateops-compose-v1\n%s\n' "$directory"
while IFS= read -r requested; do
  file=$(realpath -e -- "$requested")
  case "$file" in "$directory"/*) ;; *) exit 1;; esac
  [ -f "$file" ] || exit 1
  [ "$(stat -Lc %s -- "$file")" -le 2097152 ] || exit 1
  sha=$(sha256sum -- "$file")
  printf '%s\t%s\n' "${sha%% *}" "$file"
done
printf 'end\n'`

var composePathPattern = regexp.MustCompile(`^/[A-Za-z0-9_./ +@-]{1,511}$`)

var ErrComposeFiles = errors.New("invalid or inaccessible Compose directory or files")

type ComposeFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type ComposeFiles struct {
	Directory string        `json:"directory"`
	Files     []ComposeFile `json:"files"`
}

func ValidComposePaths(directory string, files []string) bool {
	if !ValidComposeDirectory(directory) || len(files) == 0 || len(files) > 8 {
		return false
	}
	for _, file := range files {
		if !composePathPattern.MatchString(file) || !strings.HasPrefix(path.Clean(file), path.Clean(directory)+"/") {
			return false
		}
	}
	return true
}

func ValidComposeDirectory(directory string) bool {
	return composePathPattern.MatchString(directory) && path.Clean(directory) != "/"
}

// Older Compose versions can record file names relative to the working directory.
func normalizeComposeFileLabels(directory, labels string) string {
	if !ValidComposeDirectory(directory) || path.Clean(directory) != directory {
		return labels
	}
	files := strings.Split(labels, ",")
	for i, file := range files {
		if path.IsAbs(file) {
			continue
		}
		relative := strings.TrimPrefix(file, "./")
		if relative == "" || relative == "-" || relative == "." || relative == ".." ||
			strings.HasPrefix(relative, "../") || path.IsAbs(relative) || path.Clean(relative) != relative {
			return labels
		}
		files[i] = path.Join(directory, relative)
	}
	if !ValidComposePaths(directory, files) {
		return labels
	}
	return strings.Join(files, ",")
}

func (s SSH) InspectComposeFiles(ctx context.Context, destination, bastion, directory string, files []string) (ComposeFiles, error) {
	if !ValidComposePaths(directory, files) {
		return ComposeFiles{}, ErrComposeFiles
	}
	output, err := s.run(ctx, destination, bastion, composeFilesCommand, directory+"\n"+strings.Join(files, "\n")+"\n")
	if err != nil {
		return ComposeFiles{}, err
	}
	return parseComposeFiles(output, len(files))
}

func parseComposeFiles(output string, count int) (ComposeFiles, error) {
	fields := strings.Split(output, "\n")
	if len(fields) != count+4 || fields[0] != "serverupdateops-compose-v1" ||
		fields[len(fields)-2] != "end" || fields[len(fields)-1] != "" {
		return ComposeFiles{}, ErrComposeFiles
	}
	result := ComposeFiles{Directory: fields[1]}
	seen := make(map[string]bool, count)
	var names []string
	for _, row := range fields[2 : len(fields)-2] {
		hash, name, ok := strings.Cut(row, "\t")
		if !ok || !containerID.MatchString(hash) || seen[name] || path.Clean(name) != name {
			return ComposeFiles{}, ErrComposeFiles
		}
		seen[name] = true
		names = append(names, name)
		result.Files = append(result.Files, ComposeFile{Path: name, SHA256: hash})
	}
	if !ValidComposePaths(result.Directory, names) || path.Clean(result.Directory) != result.Directory {
		return ComposeFiles{}, ErrComposeFiles
	}
	return result, nil
}
