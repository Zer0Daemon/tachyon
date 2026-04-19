package main

import (
	"fmt"
	"net/http"
	"strings"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintln(w, "<html><body><h1>Test Shop</h1><a href='/products?id=1'>Products</a><a href='/search?q=shoes'>Search</a></body></html>")
	})

	// Endpoint 1: error-based SQLi — returns MySQL syntax error on quote injection
	http.HandleFunc("/products", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.ContainsAny(id, "'\"") {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintln(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body><h2>Product ID: %s</h2><p>A great product.</p></body></html>", id)
	})

	// Endpoint 2: differential-only SQLi — no error text, just a different response length
	http.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.ContainsAny(q, "'\"") {
			w.WriteHeader(http.StatusOK)
			// Returns a drastically shorter body (leaks differential signal)
			fmt.Fprintln(w, "<html><body><p>0 results</p></body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body><h2>Search: %s</h2><p>Result 1</p><p>Result 2</p><p>Result 3</p><p>Result 4</p><p>Result 5</p><p>Result 6</p><p>Result 7</p><p>Result 8</p></body></html>", q)
	})

	// Endpoint 3: safe — should produce no SQLi finding
	http.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "<html><body><p>About us page — nothing to inject here.</p></body></html>")
	})

	fmt.Println("Test vulnerable server running on :9191")
	http.ListenAndServe(":9191", nil)
}
