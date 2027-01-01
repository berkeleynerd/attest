package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkOutputCommand(t *testing.T, want int, message string, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"attest"}, args...), &stdout, &stderr)
	got := stdout.String()
	if want == 2 {
		if got != "" {
			t.Fatalf("unexpected stdout on refusal: %s", got)
		}
		got = stderr.String()
	}
	if code != want || !strings.Contains(got, message) {
		t.Fatalf("%v: want exit %d containing %q, got %d stdout %q stderr %q", args, want, message, code, stdout.String(), stderr.String())
	}
}

func checkFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s: unexpected file contents or read error: %v", path, err)
	}
}

func TestEmptyEvidenceCommands(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "page.html"), filepath.Join(dir, "output")
	data := []byte("document" + StartMarker + EndMarker[1:])
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"verify", "extract"} {
		checkOutputCommand(t, 1, "INVALID: attestation evidence is empty", command, "--payload-out", output, input)
	}
	checkOutputCommand(t, 2, "existing attestation trailer is malformed: attestation evidence is empty",
		"sign", "--strip-existing", "-k", "unused", "--gpg", filepath.Join(dir, "no-gpg"), "-o", output, input)
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("unexpected output for empty evidence: %v", err)
	}
	checkFileBytes(t, input, data)
}

func TestExtractOutputs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "page.attest.html")
	payload := []byte("Café\r\n")
	signed := sampleAttested(t, payload)
	if err := os.WriteFile(input, signed, 0600); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseAndValidateAttestation(signed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flag string
		want []byte
	}{
		{"--payload-out", payload},
		{"--sig-out", []byte(parsed.Signature.Armor)},
		{"--evidence-out", parsed.EvidenceJSON},
	} {
		path := filepath.Join(dir, tc.flag)
		checkOutputCommand(t, 0, "extracted", "extract", tc.flag, path, input)
		checkFileBytes(t, path, tc.want)
		edit := []byte("edited copy")
		if err := os.WriteFile(path, edit, 0600); err != nil {
			t.Fatal(err)
		}
		checkOutputCommand(t, 2, "already exists", "extract", tc.flag, path, input)
		checkFileBytes(t, path, edit)
		checkOutputCommand(t, 0, "extracted", "extract", "--force", tc.flag, path, input)
		checkFileBytes(t, path, tc.want)
		checkOutputCommand(t, 2, "input", "extract", "--force", tc.flag, input, input)
		checkFileBytes(t, input, signed)
	}

	t.Run("replace one file and create two", func(t *testing.T) {
		draft := filepath.Join(dir, "draft")
		sig := filepath.Join(dir, "signature")
		evidence := filepath.Join(dir, "evidence")
		if err := os.WriteFile(draft, []byte("longer than the payload"), 0600); err != nil {
			t.Fatal(err)
		}
		checkOutputCommand(t, 0, "extracted", "extract", "--force",
			"--payload-out", draft, "--sig-out", sig, "--evidence-out", evidence, input)
		checkFileBytes(t, draft, payload)
		checkFileBytes(t, sig, []byte(parsed.Signature.Armor))
		checkFileBytes(t, evidence, parsed.EvidenceJSON)
		checkFileBytes(t, input, signed)
	})
}

func TestRefusedOutputSetLeavesFilesIntact(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "page.attest.html")
	edited := filepath.Join(dir, "draft")
	fresh := filepath.Join(dir, "new")
	signed, edit := sampleAttested(t, []byte("original")), []byte("keep this edit")
	for path, data := range map[string][]byte{input: signed, edited: edit} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(t *testing.T, message string, args ...string) {
		t.Helper()
		cmd := append([]string{"extract"}, args...)
		checkOutputCommand(t, 2, message, append(cmd, input)...)
		checkFileBytes(t, input, signed)
		checkFileBytes(t, edited, edit)
		if _, err := os.Lstat(fresh); !os.IsNotExist(err) {
			t.Fatalf("unexpected new output after refusal: %v", err)
		}
	}
	refuse(t, "already exists", "--payload-out", fresh, "--evidence-out", edited)
	refuse(t, "input", "--force", "--payload-out", edited, "--sig-out", fresh, "--evidence-out", input)
	refuse(t, "same file", "--payload-out", fresh, "--sig-out", fresh)
	refuse(t, "same file", "--force", "--payload-out", fresh, "--sig-out", fresh)
	refuse(t, "same file", "--force", "--payload-out", edited, "--sig-out", edited)
	refuse(t, "regular file", "--force", "--payload-out", edited, "--sig-out", fresh, "--evidence-out", dir)
	missing := filepath.Join(dir, "missing", "file")
	refuse(t, missing, "--force", "--payload-out", edited, "--sig-out", fresh, "--evidence-out", missing)

	t.Run("aliases", func(t *testing.T) {
		alias := filepath.Join(dir, "alias")
		if err := os.Symlink(dir, alias); err != nil {
			t.Skip(err)
		}
		refuse(t, "same file", "--force", "--payload-out", fresh, "--sig-out", filepath.Join(alias, "new"))
		link := filepath.Join(dir, "link")
		if err := os.Symlink(input, link); err != nil {
			t.Fatal(err)
		}
		refuse(t, "regular file", "--force", "--payload-out", link)
		checkOutputCommand(t, 2, "input", "extract", "--force", "--payload-out", input, link)
		checkFileBytes(t, input, signed)
	})
	t.Run("hard links", func(t *testing.T) {
		alias := filepath.Join(dir, "hardlink")
		if err := os.Link(input, alias); err != nil {
			t.Skip(err)
		}
		refuse(t, "input", "--force", "--evidence-out", alias)
		second := filepath.Join(dir, "other")
		if err := os.Link(edited, second); err != nil {
			t.Fatal(err)
		}
		refuse(t, "same file", "--force", "--payload-out", edited, "--sig-out", second)
	})
}

func TestNewOutputsRespectFilesystemCase(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input")
	payload := []byte("original")
	if err := os.WriteFile(input, sampleAttested(t, payload), 0600); err != nil {
		t.Fatal(err)
	}
	lower, upper := filepath.Join(dir, "result"), filepath.Join(dir, "Result")
	cmd := []string{"extract", "--force", "--payload-out", lower, "--sig-out", upper, input}
	if _, err := os.Stat(filepath.Join(dir, "Input")); err == nil {
		checkOutputCommand(t, 2, "same file", cmd...)
		if _, err := os.Stat(lower); !os.IsNotExist(err) {
			t.Fatalf("output left after refusal: %v", err)
		}
	} else if os.IsNotExist(err) {
		checkOutputCommand(t, 0, "extracted", cmd...)
		checkFileBytes(t, lower, payload)
		checkFileBytes(t, upper, []byte(sampleEvidence(payload).Signatures[0].Armor))
	} else {
		t.Fatal(err)
	}
}
