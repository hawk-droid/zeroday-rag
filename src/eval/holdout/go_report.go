package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

var db *sql.DB

func reportHandler(w http.ResponseWriter, r *http.Request) {
	region := r.URL.Query().Get("region")
	q := fmt.Sprintf("SELECT name, revenue FROM sales WHERE region = '%s'", region)
	rows, err := db.Query(q)
	if err != nil {
		http.Error(w, "db error", 500)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var revenue int
		rows.Scan(&name, &revenue)
		fmt.Fprintf(w, "%s: %d\n", name, revenue)
	}
}
