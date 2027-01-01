package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

type outputOptions struct {
	payload, signature, evidence string
	force                        bool
}

func outputFlags(fs *flag.FlagSet) *outputOptions {
	var o outputOptions
	fs.StringVar(&o.payload, "payload-out", "", "write signed payload")
	fs.StringVar(&o.signature, "sig-out", "", "write detached signature")
	fs.StringVar(&o.evidence, "evidence-out", "", "write decoded evidence JSON")
	fs.BoolVar(&o.force, "force", false, "overwrite existing regular output files")
	return &o
}

func (o outputOptions) empty() bool {
	return o.payload == "" && o.signature == "" && o.evidence == ""
}

type destination struct {
	path    string
	data    []byte
	file    *os.File
	info    os.FileInfo
	created bool
}

func (o outputOptions) write(input string, p ParsedAttestation) (err error) {
	if o.empty() {
		return nil
	}
	if o.signature != "" && p.Signature.Armor == "" {
		return errUnsupportedSig
	}
	source, err := os.Stat(input)
	if err != nil {
		return err
	}
	outputs := []destination{
		{path: o.payload, data: p.Payload},
		{path: o.signature, data: []byte(p.Signature.Armor)},
		{path: o.evidence, data: p.EvidenceJSON},
	}
	// Close unfinished outputs and undo reservations if preflight fails.
	defer func() {
		for _, out := range outputs {
			if out.file != nil {
				err = errors.Join(err, out.file.Close())
				if out.created {
					err = errors.Join(err, os.Remove(out.path))
				}
			}
		}
	}()
	for i := range outputs {
		if outputs[i].path != "" {
			if err := outputs[i].reserve(source, outputs[:i], o.force); err != nil {
				return err
			}
		}
	}
	for i := range outputs {
		out := &outputs[i]
		if out.file == nil {
			continue
		}
		if !out.created {
			if err := out.file.Truncate(0); err != nil {
				return err
			}
		}
		if _, err := out.file.Write(out.data); err != nil {
			return err
		}
		err := out.file.Close()
		out.file = nil
		if err != nil {
			return err
		}
	}
	return nil
}

// Reserve new names exclusively so the filesystem detects aliases even for
// two initially absent paths. Never truncate during this pass.
func (out *destination) reserve(source os.FileInfo, previous []destination, force bool) error {
	info, err := os.Lstat(out.path)
	flags := os.O_WRONLY
	switch {
	case os.IsNotExist(err):
		flags |= os.O_CREATE | os.O_EXCL
		out.created = true
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return fmt.Errorf("output must be a regular file: %s", out.path)
	case os.SameFile(source, info):
		return fmt.Errorf("output refers to the input: %s", out.path)
	default:
		for _, prev := range previous {
			if prev.info != nil && os.SameFile(prev.info, info) {
				return fmt.Errorf("outputs refer to the same file: %s and %s", prev.path, out.path)
			}
		}
		if !force {
			return fmt.Errorf("output already exists: %s (use --force to overwrite)", out.path)
		}
	}
	out.file, err = os.OpenFile(out.path, flags, 0644)
	if err != nil {
		return err
	}
	out.info, err = out.file.Stat()
	if err == nil && !out.created && !os.SameFile(info, out.info) {
		return fmt.Errorf("output changed during preflight: %s", out.path)
	}
	return err
}
