package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifyGPGToolErrors(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "page.attest.html")
	if err := os.WriteFile(input, sampleAttested(t, []byte("page")), 0600); err != nil {
		t.Fatal(err)
	}
	checkOutputCommand(t, 2, "could not start gpg", "verify", "--gpg", filepath.Join(dir, "missing-gpg"), input)

	t.Run("configuration error without status", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("stub requires /bin/sh")
		}
		helper := filepath.Join(dir, "gpg")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\necho 'configuration error' >&2\nexit 2\n"), 0700); err != nil {
			t.Fatal(err)
		}
		checkOutputCommand(t, 2, "configuration error", "verify", "--gpg", helper, input)
	})
}

func TestVerifyGPGUnusableSignature(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	t.Setenv("GNUPGHOME", newGNUPGHome(t))
	// A valid trailer with unusable signature data reaches GPG's NODATA path.
	payload := []byte("page")
	evidence := sampleEvidence(payload)
	evidence.Signatures[0].Armor = "not an OpenPGP signature\n"
	data, err := buildAttestedFile(payload, evidence)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "page.attest.html")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	checkOutputCommand(t, 1, "UNKNOWN:", "verify", input)
}
