package main

import (
	"io"
	"os"
	"path/filepath"
	"time"
)

// partialSuffix: what a file is called until the whole of it is on the disk.
const partialSuffix = ".part"

// replaceFile puts a new content at `path`: written beside it, on the disk
// (Sync) before it takes the name. A rename reaches the disk sooner than the
// data does, and a blue screen in between left a file of the right name and
// size full of zeros. The caller sees to it that two don't write one path at
// a time.
func replaceFile(path string, write func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	partial := path + partialSuffix
	file, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(partial, path)
	}
	if err != nil {
		_ = os.Remove(partial)
	}
	return err
}

// clockSlack: what is dated this little ahead of the clock is of now - asked
// with a time read a moment before it was written down.
const clockSlack = time.Minute

// fresh: what was learned `at` still holds `now`. What is dated ahead of the
// clock (it was wrong and has been set right since) doesn't: it would hold
// for as long as the clock had run ahead - months, for a dead CMOS battery.
func fresh(at, now time.Time, hold time.Duration) bool {
	age := now.Sub(at)
	return age < hold && age > -clockSlack
}
