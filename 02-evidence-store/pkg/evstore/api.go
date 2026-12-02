package evstore

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// Handler is the HTTP/JSON API; every route is a few lines over Store, so a gRPC front can call the same methods.
//
//	POST /v1/evidence          Doc                 upload one document (201 new, 200 already known)
//	GET  /v1/evidence          ?component&version&kind   current documents
//	GET  /v1/query/{name}      ?component&version&q&limit   open | stale | packages | documents | resolutions
//	POST /v1/resolutions       Resolution          triage, with a scope
//	POST /v1/rebuild                               derive the live view again from the trail
//
// token, if set, is required as a bearer token. shortcut: one shared token; per-component access comes with real authN.
func (s *Store) Handler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("POST /v1/evidence", func(w http.ResponseWriter, r *http.Request) {
		var d Doc
		if !decode(w, r, &d) {
			return
		}
		isNew, err := s.Ingest(r.Context(), d)
		code := http.StatusOK
		if isNew {
			code = http.StatusCreated
		}
		reply(w, code, map[string]bool{"new": isNew}, err)
	})
	mux.HandleFunc("GET /v1/evidence", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("component") == "" {
			reply(w, 0, nil, ErrInvalid)
			return
		}
		docs, err := s.Docs(r.Context(), q.Get("component"), q.Get("version"), q.Get("kind"))
		reply(w, http.StatusOK, docs, err)
	})
	mux.HandleFunc("GET /v1/query/{name}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		res, err := s.Query(r.Context(), r.PathValue("name"), q.Get("component"), q.Get("version"), q.Get("q"), limit)
		reply(w, http.StatusOK, res, err)
	})
	mux.HandleFunc("POST /v1/resolutions", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Resolution
			Expires string `json:"expires"` // RFC 3339, empty = never
		}
		if !decode(w, r, &in) {
			return
		}
		res := in.Resolution
		if in.Expires != "" {
			t, err := time.Parse(time.RFC3339, in.Expires)
			if err != nil {
				reply(w, 0, nil, ErrInvalid)
				return
			}
			res.Expires = &t
		}
		id, n, err := s.Resolve(r.Context(), res)
		reply(w, http.StatusCreated, map[string]int64{"id": id, "matched": n}, err)
	})
	mux.HandleFunc("POST /v1/rebuild", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.Rebuild(r.Context())
		reply(w, http.StatusOK, map[string]int{"documents": n}, err)
	})
	return auth(token, mux)
}

func auth(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			reply(w, http.StatusUnauthorized, nil, errors.New("unauthorized"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		reply(w, 0, nil, errors.Join(ErrInvalid, err))
		return false
	}
	return true
}

func reply(w http.ResponseWriter, code int, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case errors.Is(err, ErrInvalid):
		code, v = http.StatusBadRequest, map[string]string{"error": err.Error()}
	case err != nil && code != http.StatusUnauthorized:
		code, v = http.StatusInternalServerError, map[string]string{"error": err.Error()}
	case err != nil:
		v = map[string]string{"error": err.Error()}
	}
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
