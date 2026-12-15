// Package atomicfile publishes a completed file without truncating an existing one.
package atomicfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Write stages the output next to path. A callback, sync, close or replace error
// leaves the previous destination intact. The new file is created with mode 0600.
func Write(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".akca-write-*")
	if err != nil {
		return fmt.Errorf("create temporary output: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()

	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync output: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close output: %w", err)
	}
	if err := replace(tmp, path); err != nil {
		return fmt.Errorf("publish output: %w", err)
	}
	return nil
}
