// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakePictures is the body of a fake qrencode that answers with a different
// fixed output for each picture type.
const fakePictures = `cat > "$dir/stdin"
case " $* " in
*" PNG "*) printf '\211PNG\r\n\032\nfake picture' ;;
*) printf '█▀▄ fake terminal picture\n' ;;
esac
`

type fakeTool struct{ path, dir string }

// fakeQRencode writes a shell script that stands in for qrencode. It records
// its arguments and environment, then runs body with $dir set.
func fakeQRencode(t *testing.T, body string) fakeTool {
	t.Helper()
	dir := t.TempDir()
	f := fakeTool{path: filepath.Join(dir, "qrencode"), dir: dir}
	script := "#!/bin/sh\ndir='" + dir + "'\nprintf '%s\\n' \"$@\" > \"$dir/args\"\nenv > \"$dir/env\"\n" + body
	// No parallel test may fork while the script is open for writing, or
	// running it can fail with "text file busy".
	syscall.ForkLock.RLock()
	err := os.WriteFile(f.path, []byte(script), 0o700)
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fakeTool) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkCall checks the last call: its arguments, the configuration on standard
// input, and no private key on the command line or in the environment.
func (f fakeTool) checkCall(t *testing.T, conf string, key Key, args ...string) {
	t.Helper()
	if got := strings.Fields(f.read(t, "args")); !slices.Equal(got, args) {
		t.Fatalf("arguments = %q, want %q", got, args)
	}
	if f.read(t, "stdin") != conf {
		t.Fatal("standard input is not the exact configuration")
	}
	if strings.Contains(f.read(t, "args"), key.String()) {
		t.Fatal("private key in an argument")
	}
	if strings.Contains(f.read(t, "env"), key.String()) {
		t.Fatal("private key in the environment")
	}
}

func testConf(t *testing.T) (string, Key) {
	t.Helper()
	priv, _ := mustKey(t)
	// Bytes that a shell or a text mode could change, and no final newline.
	return "[Interface]\nPrivateKey = " + priv.String() + "\n# %s \\n $HOME 'é' \r\n\n# end", priv
}

func stalePNG(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "client-1.png")
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestQRencodeGetsTheConfOnStdinOnly(t *testing.T) {
	t.Parallel()
	conf, key := testConf(t)
	tool := fakeQRencode(t, fakePictures)
	dir := t.TempDir()
	stale := stalePNG(t, dir)

	_, pngPath, err := writeClientFiles(context.Background(), tool.path, dir, "client-1", conf)
	if err != nil {
		t.Fatal(err)
	}
	tool.checkCall(t, conf, key, "-l", "M", "-8", "-t", "PNG", "-s", "8", "-o", "-")
	if pngPath != stale {
		t.Fatalf("PNG path = %q", pngPath)
	}
	png, err := os.ReadFile(pngPath)
	if err != nil || string(png) != "\x89PNG\r\n\x1a\nfake picture" {
		t.Fatalf("PNG file does not hold what the tool wrote: %q %v", png, err)
	}
	if st, err := os.Stat(pngPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("PNG mode: %v %v", st, err)
	}

	q, err := terminalQR(context.Background(), tool.path, conf)
	if err != nil || q != "█▀▄ fake terminal picture\n" {
		t.Fatalf("terminal QR = %q, %v", q, err)
	}
	tool.checkCall(t, conf, key, "-l", "M", "-8", "-t", "UTF8", "-o", "-")
}

func TestNoQRencodeWritesOnlyTheConf(t *testing.T) {
	t.Parallel()
	conf, _ := testConf(t)
	dir := t.TempDir()
	stale := stalePNG(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "client-1.conf"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	confPath, pngPath, err := writeClientFiles(context.Background(), "", dir, "client-1", conf)
	if err != nil || pngPath != "" {
		t.Fatalf("PNG path %q, error %v", pngPath, err)
	}
	if got, err := os.ReadFile(confPath); err != nil || string(got) != conf {
		t.Fatalf("conf not written: %v", err)
	}
	if st, err := os.Stat(confPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("an older conf kept its mode: %v %v", st, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale PNG left: %v", err)
	}
}

func TestQRencodeFailureDoesNotLeakTheKey(t *testing.T) {
	t.Parallel()
	conf, key := testConf(t)
	// The tool echoes its input to both outputs and then fails.
	tool := fakeQRencode(t, "tee /dev/stderr\nexit 3\n")
	dir := t.TempDir()
	stale := stalePNG(t, dir)
	_, _, pngErr := writeClientFiles(context.Background(), tool.path, dir, "client-1", conf)
	q, textErr := terminalQR(context.Background(), tool.path, conf)
	if q != "" {
		t.Fatal("a failed call returned a picture")
	}
	for _, err := range []error{pngErr, textErr} {
		if err == nil || err.Error() != "qrencode: exit status 3" {
			t.Fatalf("error = %s", strings.ReplaceAll(fmt.Sprint(err), key.String(), "<key>"))
		}
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("PNG left after a failure: %v", err)
	}
}

func TestQRencodeIsStoppedByTheContext(t *testing.T) {
	t.Parallel()
	conf, _ := testConf(t)
	tool := fakeQRencode(t, "exec sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := terminalQR(ctx, tool.path, conf); err == nil {
		t.Fatal("no error from a tool that hangs")
	}
	if el := time.Since(start); el >= qrencodeTimeout {
		t.Fatalf("returned after %v", el)
	}
}

// runClients runs the peer with two generated clients and stops it at once.
func runClients(t *testing.T, qrencode, dir string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	code := runWithQRencode(ctx, []string{"--listen", "127.0.0.1:0", "--peers", "2", "--public-address", "192.0.2.10",
		"--out-dir", dir, "--print-keys"}, &stdout, &stderr, qrencode)
	return code, stdout.String(), stderr.String()
}

func TestRunWithoutQRencode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stale := stalePNG(t, dir)
	code, stdout, stderr := runClients(t, "", dir)
	if code != 0 {
		t.Fatalf("run exit %d: %s", code, stdout)
	}
	if strings.Contains(stdout, "qr_png") || !strings.Contains(stdout, `"conf":`) {
		t.Fatalf("client events:\n%s", stdout)
	}
	if n := strings.Count(stderr, "qrencode is not installed"); n != 1 {
		t.Fatalf("missing-tool line printed %d times", n)
	}
	if strings.ContainsAny(stderr, "█▀▄") {
		t.Fatal("terminal picture printed without qrencode")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale PNG left: %v", err)
	}
}

func TestRunWithQRencode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, stdout, stderr := runClients(t, fakeQRencode(t, fakePictures).path, dir)
	if code != 0 {
		t.Fatalf("run exit %d: %s", code, stdout)
	}
	if strings.Count(stdout, `"qr_png":`) != 2 || strings.Count(stderr, "fake terminal picture") != 2 {
		t.Fatal("pictures missing for the two clients")
	}
	if strings.Contains(stderr, "not installed") {
		t.Fatal("missing-tool line printed with a tool")
	}
}

func TestRunWithFailingQRencode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, stdout, stderr := runClients(t, fakeQRencode(t, "tee /dev/stderr\nexit 3\n").path, dir)
	if code != 1 || !strings.Contains(stdout, "qrencode: exit status 3") {
		t.Fatalf("run exit %d", code)
	}
	key, err := readKeyFile(filepath.Join(dir, "client-1.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout+stderr, key.String()) {
		t.Fatal("private key in an event or on stderr")
	}
}

func TestInstalledQRencode(t *testing.T) {
	t.Parallel()
	tool := findQRencode()
	if tool == "" {
		t.Skip("qrencode is not installed")
	}
	conf, _ := testConf(t)
	_, pngPath, err := writeClientFiles(context.Background(), tool, t.TempDir(), "client-1", conf)
	if err != nil {
		t.Fatal(err)
	}
	png, err := os.ReadFile(pngPath)
	if err != nil || !bytes.HasPrefix(png, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("QR file is not a PNG: %v", err)
	}
	if q, err := terminalQR(context.Background(), tool, conf); err != nil || !strings.ContainsAny(q, "█▀▄") {
		t.Fatalf("terminal QR: %v", err)
	}
}
