package auth

import (
	"html/template"
	"net/http"
	"strings"
	"time"
)

var loginPage = template.Must(template.New("login").Parse(`<form method="post">
<input name="user"><input name="pass" type="password">
<input type="hidden" name="next" value="{{.Next}}"><button>Sign in</button></form>`))

type Handler struct {
	Users    UserStore
	Sessions SessionStore
}

func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") {
		return "/dashboard"
	}
	return next
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if r.Method == http.MethodGet {
		loginPage.Execute(w, map[string]string{"Next": next})
		return
	}
	user := r.PostFormValue("user")
	pass := r.PostFormValue("pass")
	u, err := h.Users.Check(r.Context(), user, pass)
	if err != nil {
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	sid, err := h.Sessions.Create(r.Context(), u.ID)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, Path: "/"})
	target := safeNext(r.PostFormValue("next"))
	http.Redirect(w, r, target, http.StatusFound)
}
