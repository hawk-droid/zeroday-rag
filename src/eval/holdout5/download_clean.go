package files

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const root = "/srv/public"

func Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	full, err := filepath.Abs(filepath.Join(root, filepath.Clean("/"+name)))
	if err != nil || !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, full)
}
