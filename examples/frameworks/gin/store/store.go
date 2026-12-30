package store

import (
	"database/sql"
	"net/http"
	"os"
	"os/exec"
)

var db *sql.DB

func FindUsers(name string) {
	query := "SELECT * FROM users WHERE name = '" + name + "'"
	db.Query(query)
}

func Archive(name string) {
	exec.Command("sh", "-c", "tar czf /tmp/out.tgz "+name).Run()
}

func ReadReport(file string) {
	os.Open("/srv/reports/" + file)
}

func Download(url string) {
	http.Get(url)
}
