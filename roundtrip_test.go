package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignRejectsMarkerCompletedByTrailer(t *testing.T) {
	for _, tc := range []struct {
		marker string
		want   error
	}{{StartMarker, errPayloadStartMark}, {EndMarker, errPayloadEndMark}} {
		dir := t.TempDir()
		input, output := filepath.Join(dir, "input.html"), filepath.Join(dir, "output.html")
		payload := []byte("document" + strings.TrimSuffix(tc.marker, "\n"))
		if err := os.WriteFile(input, payload, 0600); err != nil {
			t.Fatal(err)
		}
		checkOutputCommand(t, 2, tc.want.Error(), "sign", "-k", "unused", "--gpg", filepath.Join(dir, "no-gpg"), "-o", output, input)
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Fatalf("unexpected output for %q: %v", tc.marker, err)
		}
		checkFileBytes(t, input, payload)
	}
}

func FuzzPayloadRoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("<html>no final newline</html>"))
	f.Add([]byte("<html>café — 東京</html>\n"))
	f.Add([]byte("<html>\r\n  line\t \r\n</html>\r\n"))
	f.Add([]byte(" \r\n\t\n\n"))
	f.Add([]byte{0x00, 0xff, 0x80, '\r', '\n'})
	for _, marker := range []string{StartMarker, EndMarker} {
		lastLine := strings.TrimSuffix(marker, "\n")
		f.Add([]byte("page" + lastLine))
		f.Add([]byte("page" + lastLine + "x"))
	}

	f.Fuzz(func(t *testing.T, original []byte) {
		// Check the actual join, including the first byte of the trailer.
		joined := append(bytes.Clone(original), StartMarker[0])
		if bytes.Contains(joined, []byte(StartMarker)) || bytes.Contains(joined, []byte(EndMarker)) {
			if _, err := buildAttestedFile(original, sampleEvidence(original)); err == nil {
				t.Fatal("accepted a reserved marker in the payload or at its boundary")
			}
			return
		}
		payload, err := payloadForSigning(bytes.Clone(original), false)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(payload, original) {
			t.Fatal("signing input changed")
		}

		attested := sampleAttested(t, payload)
		if !bytes.HasPrefix(attested, original) || bytes.Index(attested, []byte(StartMarker)) != len(original) {
			t.Fatal("trailer does not immediately follow the original bytes")
		}
		parsed, err := parseAndValidateAttestation(attested)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(parsed.Payload, original) {
			t.Fatal("extracted payload changed")
		}
		stripped, err := payloadForSigning(attested, true)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(stripped, original) {
			t.Fatal("re-signing input changed")
		}
	})
}
