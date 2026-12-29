package store

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
)

type Users struct {
	DB *sql.DB
}

func (u *Users) FindByName(name string) (*sql.Rows, error) {
	query := buildQuery(name)
	return u.DB.Query(query)
}

func buildQuery(name string) string {
	return fmt.Sprintf("SELECT id, email FROM users WHERE name = '%s'", name)
}

func Checksum(password string) [16]byte {
	return md5.Sum([]byte(password))
}

var insecureTLS = &tls.Config{InsecureSkipVerify: true}
