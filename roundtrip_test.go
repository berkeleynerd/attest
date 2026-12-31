package main

import (
	"bytes"
	"testing"
)

func FuzzPayloadRoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("<html>no final newline</html>"))
	f.Add([]byte("<html>café — 東京</html>\n"))
	f.Add([]byte("<html>\r\n  line\t \r\n</html>\r\n"))
	f.Add([]byte(" \r\n\t\n\n"))
	f.Add([]byte{0x00, 0xff, 0x80, '\r', '\n'})

	f.Fuzz(func(t *testing.T, original []byte) {
		// The literal framing markers are reserved and cannot be signed.
		if bytes.Contains(original, []byte(StartMarker)) || bytes.Contains(original, []byte(EndMarker)) {
			t.Skip()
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
