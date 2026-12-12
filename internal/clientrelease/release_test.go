package clientrelease

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSignedReleaseFiles(t *testing.T) {
	if !ValidVersion("v1.0.0") || ValidVersion("v1.0.0-rc.1") || ValidVersion("v1.0.0/../main") {
		t.Fatal("unexpected stable version validation")
	}
	sum := strings.Repeat("a", 64)
	line := sum + "  archive.tar.gz\n"
	if digest, err := archiveChecksum(line, "archive.tar.gz"); err != nil || digest != sum {
		t.Fatalf("checksum = %q, %v", digest, err)
	}
	if _, err := archiveChecksum(line+line, "archive.tar.gz"); err == nil {
		t.Fatal("accepted duplicate archive entries")
	}
}

func TestReleaseExtractsOnlySelectedFiles(t *testing.T) {
	var buffer bytes.Buffer
	zip := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(zip)
	add := func(name, value string) {
		t.Helper()
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(value))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv6"
	}
	add("../outside", "unexpected")
	add("BUILD-INFO", "version=v1.0.0\ntarget=linux/"+arch+"\n")
	add("serverupdateops", "client")
	for _, other := range []string{"amd64", "arm64", "arm"} {
		if other != runtime.GOARCH {
			add("serverupdateops-agents/serverupdateops-linux-"+other, "agent")
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zip.Close(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "stage")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if files, err := extract(buffer.Bytes(), dir, "v1.0.0", arch); err != nil || len(files) != 3 {
		t.Fatalf("files = %v, %v", files, err)
	}
	if _, err := os.Stat(filepath.Join(root, "outside")); !os.IsNotExist(err) {
		t.Fatalf("unexpected extracted path: %v", err)
	}
}

func TestPublishedReleaseVerification(t *testing.T) {
	if os.Getenv("SERVERUPDATEOPS_TEST_PUBLIC_RELEASE") != "1" {
		t.Skip("requires access to the official release archive")
	}
	if files, err := Stage(t.Context(), "v1.0.0", t.TempDir()); err != nil || len(files) != 3 {
		t.Fatalf("published files = %v, %v", files, err)
	}
	if _, err := Latest(context.Background()); err != nil {
		t.Fatal(err)
	}
}
