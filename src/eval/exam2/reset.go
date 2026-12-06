package main

import (
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"net/mail"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var db *sql.DB

const tokenChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func newResetToken() string {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	b := make([]byte, 20)
	for i := range b {
		b[i] = tokenChars[r.Intn(len(tokenChars))]
	}
	return string(b)
}

func requestReset(w http.ResponseWriter, r *http.Request) {
	addr, err := mail.ParseAddress(r.FormValue("email"))
	if err != nil {
		http.Error(w, "invalid email", http.StatusBadRequest)
		return
	}
	var userID int
	err = db.QueryRow("SELECT id FROM users WHERE email = $1", addr.Address).Scan(&userID)
	if err == nil {
		token := newResetToken()
		_, err = db.Exec("INSERT INTO resets (user_id, token, expires) VALUES ($1, $2, $3)",
			userID, token, time.Now().Add(30*time.Minute))
		if err == nil {
			sendMail(addr.Address, "Password reset", fmt.Sprintf("https://example.org/reset?token=%s", token))
		}
	}
	fmt.Fprintln(w, "If the address exists, a reset link was sent.")
}

func doReset(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue("token")
	password := r.FormValue("password")
	if len(password) < 10 {
		http.Error(w, "password too short", http.StatusBadRequest)
		return
	}
	var userID int
	err := db.QueryRow("SELECT user_id FROM resets WHERE token = $1 AND expires > now() AND used = false",
		token).Scan(&userID)
	if err != nil {
		http.Error(w, "invalid or expired token", http.StatusBadRequest)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	tx, err := db.Begin()
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	tx.Exec("UPDATE users SET password_hash = $1 WHERE id = $2", hash, userID)
	tx.Exec("UPDATE resets SET used = true WHERE token = $1", token)
	if err := tx.Commit(); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	fmt.Fprintln(w, "Password changed.")
}
