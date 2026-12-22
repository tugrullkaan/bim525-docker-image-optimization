package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Go sunucusu çalışıyor | Sürüm: %s | OS/Arch: %s/%s | Zaman: %s\n",
			runtime.Version(),
			runtime.GOOS,
			runtime.GOARCH,
			time.Now().Format(time.RFC3339),
		)
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})

	addr := ":" + port
	log.Printf("Sunucu %s adresinde başlatılıyor...", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("Sunucu başlatılamadı: %v", err)
	}
}
