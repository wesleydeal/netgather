package network

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

//go:embed oui.tsv.gz
var ouiGZ []byte

var (
	ouiOnce  sync.Once
	ouiTable map[string]string
)

func loadOUI() {
	ouiTable = make(map[string]string, 42000)
	zr, err := gzip.NewReader(bytes.NewReader(ouiGZ))
	if err != nil {
		return
	}
	defer func() { _ = zr.Close() }()
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "\t")
		if ok && len(k) == 6 && v != "" {
			ouiTable[k] = v
		}
	}
}

// LookupOUI returns the IEEE vendor name for a MAC address (or "Randomized / local"
// when the locally administered bit is set and no registered OUI matches).
func LookupOUI(mac string) string {
	ouiOnce.Do(loadOUI)
	var b strings.Builder
	b.Grow(6)
	for _, r := range mac {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			if r >= 'a' && r <= 'f' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			if b.Len() == 6 {
				break
			}
		}
	}
	if b.Len() < 6 {
		return ""
	}
	prefix := b.String()
	if v, ok := ouiTable[prefix]; ok {
		return v
	}
	if firstByte, err := strconv.ParseUint(prefix[:2], 16, 8); err == nil && firstByte&0x02 != 0 {
		return "Randomized / local"
	}
	return ""
}
