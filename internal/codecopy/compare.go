package codecopy

import "strings"

const (
	around     = 3    // lines shown before and after a change
	maxDiff    = 2000 // lines of a middle part that are compared one by one
	maxShown   = 400  // lines of one change
	maxDiffRow = 400  // letters of one line
)

// compare returns the lines that differ between two texts, with a few around them.
func compare(old, now string) (lines []Line, added, removed int, cut bool) {
	a, b := split(old), split(now)
	from := 0
	for from < len(a) && from < len(b) && a[from] == b[from] {
		from++
	}
	endA, endB := len(a), len(b)
	for endA > from && endB > from && a[endA-1] == b[endB-1] {
		endA--
		endB--
	}
	all := make([]Line, 0, endA-from+endB-from+2*around)
	for _, x := range a[max(0, from-around):from] {
		all = append(all, Line{" ", x})
	}
	all = append(all, middle(a[from:endA], b[from:endB])...)
	for _, x := range a[endA:min(len(a), endA+around)] {
		all = append(all, Line{" ", x})
	}
	if from > around {
		lines = append(lines, Line{Kind: "…"})
	}
	near := make([]bool, len(all))
	for i, x := range all {
		if x.Kind == " " {
			continue
		}
		if x.Kind == "+" {
			added++
		} else {
			removed++
		}
		for j := max(0, i-around); j <= min(len(all)-1, i+around); j++ {
			near[j] = true
		}
	}
	gap := false
	for i, x := range all {
		if !near[i] {
			gap = true
			continue
		}
		if gap {
			lines = append(lines, Line{Kind: "…"})
			gap = false
		}
		if len(lines) >= maxShown {
			return lines, added, removed, true
		}
		if r := []rune(x.Text); len(r) > maxDiffRow {
			x.Text, cut = string(r[:maxDiffRow])+"…", true
		}
		lines = append(lines, x)
	}
	if gap || endA+around < len(a) {
		lines = append(lines, Line{Kind: "…"})
	}
	return lines, added, removed, cut
}

func split(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// middle compares line by line, with the longest common part kept. Very long parts are shown as removed and added.
func middle(a, b []string) []Line {
	out := make([]Line, 0, len(a)+len(b))
	if len(a) > maxDiff || len(b) > maxDiff {
		for _, x := range a {
			out = append(out, Line{"-", x})
		}
		for _, x := range b {
			out = append(out, Line{"+", x})
		}
		return out
	}
	width := len(b) + 1
	common := make([]uint16, (len(a)+1)*width)
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				common[i*width+j] = common[(i+1)*width+j+1] + 1
			} else {
				common[i*width+j] = max(common[(i+1)*width+j], common[i*width+j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, Line{" ", a[i]})
			i++
			j++
		case j == len(b) || i < len(a) && common[(i+1)*width+j] >= common[i*width+j+1]:
			out = append(out, Line{"-", a[i]})
			i++
		default:
			out = append(out, Line{"+", b[j]})
			j++
		}
	}
	return out
}
