package preview

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Chat clients call /api/preview?url=... to show a title card for links in messages.

var client = &http.Client{Timeout: 5 * time.Second}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type card struct {
	URL   string `json:"url"`
	Title string `json:"title"`
}

func PreviewHandler(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("url"))
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		http.Error(w, "invalid url", http.StatusBadRequest)
		return
	}

	resp, err := client.Get(u.String())
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		http.Error(w, "read failed", http.StatusBadGateway)
		return
	}
	c := card{URL: u.String()}
	if m := titleRe.FindSubmatch(body); m != nil {
		c.Title = strings.TrimSpace(string(m[1]))
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(c)
}
