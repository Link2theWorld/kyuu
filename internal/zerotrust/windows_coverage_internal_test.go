package zerotrust

import (
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
)

func TestWindowsLawSectionsAreCollectorSections(t *testing.T) {
	known := make(map[string]bool)
	for _, s := range collectors.WindowsSections {
		known[s] = true
	}
	for law, sections := range windowsLawSections {
		for _, s := range sections {
			if !known[s] {
				t.Errorf("%s depends on unknown section %q", law, s)
			}
		}
	}
}
