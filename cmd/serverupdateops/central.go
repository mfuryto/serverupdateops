package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func runCentral(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	if len(args) > 0 && (args[0] == "backup" || args[0] == "restore") {
		return runCentralBackup(ctx, args, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "work" {
		return runCentralWorker(ctx, args[1:], diagnostics, discovery.SSH{})
	}
	const command = "central serve"
	if len(args) == 0 || args[0] != "serve" {
		return invalidCommand(diagnostics)
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listen := flags.String("listen", "127.0.0.1:8443", "loopback address and port")
	certFile := flags.String("cert", "", "server certificate")
	keyFile := flags.String("key", "", "server private key")
	caFile := flags.String("client-ca", "", "client certificate authority")
	identitiesPath := flags.String("identities", "", "role and host scope policy file")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *certFile == "" || *keyFile == "" || *caFile == "" || *identitiesPath == "" {
		return invalidCommand(diagnostics)
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return report(diagnostics, command, errors.New("central lab requires a numeric loopback listen address"))
	}
	roots, err := readCentralCA(*caFile)
	if err != nil {
		return report(diagnostics, command, err)
	}
	certificate, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return report(diagnostics, command, errors.New("could not load the server certificate and key"))
	}
	identities, err := openRegularInput(*identitiesPath, "central identity policy")
	if err != nil {
		return report(diagnostics, command, err)
	}
	a, err := app.FromEnvironment()
	if err != nil {
		identities.Close()
		return report(diagnostics, command, err)
	}
	handler, err := a.CentralHandler(identities)
	identities.Close()
	if err != nil {
		return report(diagnostics, command, err)
	}
	server := &http.Server{
		Handler: handler,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
			ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0),
	}
	err = a.WithCentralController(func() error {
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		done := make(chan error, 1)
		go func() { done <- server.ServeTLS(listener, "", "") }()
		fmt.Fprintln(diagnostics, "Central lab listening on", listener.Addr())
		select {
		case err = <-done:
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = server.Shutdown(shutdown)
			if err != nil {
				_ = server.Close()
			}
		}
		return err
	})
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return report(diagnostics, command, err)
	}
	return 0
}

func runCentralBackup(ctx context.Context, args []string, output, diagnostics io.Writer) int {
	if len(args) != 3 {
		return invalidCommand(diagnostics)
	}
	command := "central " + args[0]
	a, err := app.FromEnvironment()
	if err != nil {
		return report(diagnostics, command, err)
	}
	var summary app.CentralBackupSummary
	if args[0] == "backup" {
		summary, err = a.BackupCentral(ctx, args[1], args[2])
	} else {
		summary, err = a.RestoreCentral(ctx, args[1], args[2])
	}
	if err == nil {
		err = json.NewEncoder(output).Encode(summary)
	}
	if err != nil {
		return report(diagnostics, command, err)
	}
	return 0
}

func readCentralCA(path string) (*x509.CertPool, error) {
	ca, err := openRegularInput(path, "central CA input")
	if err != nil {
		return nil, err
	}
	defer ca.Close()
	pem, err := io.ReadAll(io.LimitReader(ca, local.MaxSize+1))
	roots := x509.NewCertPool()
	if err != nil || len(pem) > local.MaxSize || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid central CA input")
	}
	return roots, nil
}

func runCentralWorker(ctx context.Context, args []string, diagnostics io.Writer, observer app.ConfigurationInspector) int {
	const command = "central work"
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	address := flags.String("url", "https://127.0.0.1:8443", "loopback HTTPS controller origin")
	certPath := flags.String("cert", "", "worker certificate")
	keyPath := flags.String("key", "", "worker private key")
	caPath := flags.String("server-ca", "", "controller certificate authority")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *certPath == "" || *keyPath == "" || *caPath == "" {
		return invalidCommand(diagnostics)
	}
	origin, err := url.Parse(*address)
	if err != nil || origin.Scheme != "https" || !net.ParseIP(origin.Hostname()).IsLoopback() ||
		origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return report(diagnostics, command, errors.New("central lab worker requires a numeric loopback HTTPS origin"))
	}
	roots, err := readCentralCA(*caPath)
	if err != nil {
		return report(diagnostics, command, err)
	}
	cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return report(diagnostics, command, errors.New("could not load worker certificate and key"))
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a, err := app.FromEnvironment()
	if err != nil {
		return report(diagnostics, command, err)
	}
	processed, err := a.RunCentralWorker(ctx, client, "https://"+origin.Host, observer)
	if err != nil {
		return report(diagnostics, command, err)
	}
	if processed {
		fmt.Fprintln(diagnostics, "Assessment result submitted")
	} else {
		fmt.Fprintln(diagnostics, "No eligible assessment requests")
	}
	return 0
}
