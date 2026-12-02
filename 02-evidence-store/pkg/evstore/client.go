package evstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// Client talks to the HTTP API.
type Client struct {
	URL, Token string
	HTTP       *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, body)
	if err != nil {
		return err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	h := c.HTTP
	if h == nil {
		h = http.DefaultClient
	}
	resp, err := h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, e.Error)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Upload sends one document; it reports false if the server already had it.
func (c *Client) Upload(ctx context.Context, d Doc) (bool, error) {
	var r struct{ New bool }
	err := c.do(ctx, "POST", "/v1/evidence", d, &r)
	return r.New, err
}

func (c *Client) Download(ctx context.Context, component, version, kind string) (docs []Doc, err error) {
	err = c.do(ctx, "GET", "/v1/evidence?"+url.Values{"component": {component}, "version": {version}, "kind": {kind}}.Encode(), nil, &docs)
	return
}

func (c *Client) Query(ctx context.Context, name, component, version, q string, limit int) (r Result, err error) {
	err = c.do(ctx, "GET", "/v1/query/"+name+"?"+url.Values{"component": {component}, "version": {version}, "q": {q}, "limit": {strconv.Itoa(limit)}}.Encode(), nil, &r)
	return
}

// Resolve creates a resolution; expires is RFC 3339 or "".
func (c *Client) Resolve(ctx context.Context, r Resolution, expires string) (id, matched int64, err error) {
	var out struct{ ID, Matched int64 }
	err = c.do(ctx, "POST", "/v1/resolutions", struct {
		Resolution
		Expires string `json:"expires"`
	}{r, expires}, &out)
	return out.ID, out.Matched, err
}

func (c *Client) Rebuild(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/rebuild", nil, nil)
}
