package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"demo-app/go/store"
)

type Server struct {
	users *store.Users
	db    *sql.DB
}

func (s *Server) Search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	s.users.FindByName(name)
}

func (s *Server) Ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func (s *Server) Download(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join("/srv/files", r.URL.Query().Get("file"))
	data, _ := os.ReadFile(path)
	w.Write(data)
}

// Order is safe: the id is converted to an integer and bound as a parameter.
func (s *Server) Order(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		return
	}
	s.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", id))
	s.db.Query("SELECT * FROM orders WHERE owner = ?", r.FormValue("owner"))
}

func (s *Server) Proxy(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get(r.URL.Query().Get("url"))
	fmt.Fprintf(w, "status %v", resp.Status)
}

func main() {
	db, _ := sql.Open("postgres", "postgres://app:S3cr3t-Pg-91xQ@db.internal:5432/app")
	s := &Server{users: &store.Users{DB: db}, db: db}
	http.HandleFunc("/search", s.Search)
	http.ListenAndServe(":8000", nil)
}
