package store

import (
	"os"
	"path/filepath"
	"strings"
)

func FindUsersSafely(name string) {
	db.Query("SELECT * FROM users WHERE name = ?", name)
}

func ReadReportSafely(file string) {
	path := filepath.Clean("/srv/reports/" + file)
	if !strings.HasPrefix(path, "/srv/reports/") {
		return
	}
	os.Open(path)
}
