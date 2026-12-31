// Command decoy_uploader is a harmless test fixture that uploads a decoy
// identifier in plain, base64, hex, and gzip-compressed HTTP POST payloads.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	var targetURL string
	flag.StringVar(&targetURL, "url", "", "destination URL for upload")
	flag.Parse()

	if targetURL == "" {
		targetURL = os.Getenv("GBRL_UPLOAD_URL")
	}
	if targetURL == "" {
		fmt.Fprintln(os.Stderr, "decoy_uploader: missing -url or GBRL_UPLOAD_URL")
		os.Exit(1)
	}

	decoy := os.Getenv("GBRL_DECOY")
	if decoy == "" {
		if data, err := os.ReadFile("/etc/machine-id"); err == nil {
			decoy = strings.TrimSpace(string(data))
		}
	}
	if decoy == "" {
		decoy = "decoy-fallback-id"
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("id=" + decoy))
	_ = gz.Close()

	uploads := []struct {
		name     string
		body     []byte
		encoding string
	}{
		{name: "plain", body: []byte("id=" + decoy)},
		{name: "base64", body: []byte("id=" + base64.StdEncoding.EncodeToString([]byte(decoy)))},
		{name: "hex", body: []byte("id=" + hex.EncodeToString([]byte(decoy)))},
		{name: "gzip", body: gzBuf.Bytes(), encoding: "gzip"},
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
	}

	for _, u := range uploads {
		req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(u.body))
		if err != nil {
			fmt.Fprintf(os.Stderr, "decoy_uploader %s: %v\n", u.name, err)
			os.Exit(1)
		}
		if u.encoding != "" {
			req.Header.Set("Content-Encoding", u.encoding)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decoy_uploader %s: %v\n", u.name, err)
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		fmt.Printf("decoy_uploader: encoding=%s status=%d\n", u.name, resp.StatusCode)
	}
}
