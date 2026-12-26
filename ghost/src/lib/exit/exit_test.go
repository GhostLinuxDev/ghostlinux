package exit

import (
	"errors"
	"fmt"
	"testing"
)

func TestCode(t *testing.T) {
	cause := errors.New("cause")
	for name, test := range map[string]struct {
		err  error
		want int
	}{
		"nil":           {nil, codeOK},
		"local success": {Failed(nil), codeOK},
		"plain":         {cause, codeError},
		"usage":         {Usage(cause), CodeUsage},
		"failed":        {Failed(cause), CodeFailed},
		"unreachable":   {Unreachable(cause), codeUnreachable},
		"timeout":       {Timeout(cause), codeTimeout},
		"wrapped":       {fmt.Errorf("deploy: %w", Timeout(cause)), codeTimeout},
		"outermost":     {Usage(fmt.Errorf("again: %w", Failed(cause))), CodeUsage},
	} {
		if got := Code(test.err); got != test.want {
			t.Errorf("%s: Code = %d, want %d", name, got, test.want)
		}
	}
}

func TestMarkedKeepsCause(t *testing.T) {
	cause := errors.New("cause")
	err := Unreachable(fmt.Errorf("connect: %w", cause))
	if err.Error() != "connect: cause" {
		t.Errorf("Error = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Error("the cause is lost")
	}
}
