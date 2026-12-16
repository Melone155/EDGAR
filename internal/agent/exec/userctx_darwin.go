//go:build darwin

package exec

import (
	"errors"
	osexec "os/exec"
)

type userCtx struct {
	env  []string
	dir  string
	work string
	name string
}

func (u *userCtx) Close() {}

func ownFile(string, *userCtx) error { return nil }

func (ru *run) newUserCtx() (*userCtx, error) {
	return nil, errors.New("„als Benutzer ausführen“ ist für macOS zurückgestellt")
}

func applyUser(*osexec.Cmd, *userCtx) {}
