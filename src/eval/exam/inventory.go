package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"

	_ "github.com/lib/pq"
)

type Item struct {
	ID       int     `json:"id"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Price    float64 `json:"price"`
	Stock    int     `json:"stock"`
}

var db *sql.DB

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func scanItems(rows *sql.Rows) ([]Item, error) {
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.Name, &it.Category, &it.Price, &it.Stock); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func getItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	rows, err := db.Query("SELECT id, name, category, price, stock FROM items WHERE id = $1", id)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	items, err := scanItems(rows)
	if err != nil || len(items) == 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, items[0])
}

func searchItems(w http.ResponseWriter, r *http.Request) {
	category := r.URL.Query().Get("category")
	maxPrice, err := strconv.ParseFloat(r.URL.Query().Get("max_price"), 64)
	if err != nil {
		maxPrice = 1e9
	}
	query := fmt.Sprintf("SELECT id, name, category, price, stock FROM items WHERE category = '%s' AND price <= %f ORDER BY price", category, maxPrice)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	items, err := scanItems(rows)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func updateStock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, err1 := strconv.Atoi(r.FormValue("id"))
	delta, err2 := strconv.Atoi(r.FormValue("delta"))
	if err1 != nil || err2 != nil {
		http.Error(w, "bad input", http.StatusBadRequest)
		return
	}
	if _, err := db.Exec("UPDATE items SET stock = stock + $1 WHERE id = $2", delta, id); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	var err error
	db, err = sql.Open("postgres", "postgres://inventory@localhost/inventory?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/items", getItem)
	http.HandleFunc("/items/search", searchItems)
	http.HandleFunc("/items/stock", requireStaff(updateStock))
	log.Fatal(http.ListenAndServe("127.0.0.1:8090", nil))
}
