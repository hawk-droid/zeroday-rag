package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

// deleteUser is mounted at /api/users/delete behind the login middleware.
func deleteUser(w http.ResponseWriter, r *http.Request) {
	session := currentSession(r)
	if session == nil {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	id := r.URL.Query().Get("id")
	if _, err := db.Exec("DELETE FROM users WHERE id = $1", id); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
