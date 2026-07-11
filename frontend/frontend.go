package frontend

import (
	"embed"
	"io/fs"

	"github.com/oarkflow/fh"
)

//go:embed assets/*
var assets embed.FS

// Register installs the dependency-free browser UI. The frontend is served by
// the same origin as the API, so session cookies and CSRF protection work
// without CORS exceptions.
func Register(app *fh.App) {
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	serve := func(name, contentType string) fh.HandlerFunc {
		return func(c fh.Ctx) error {
			body, err := fs.ReadFile(static, name)
			if err != nil {
				return c.Status(fh.StatusNotFound).SendString("asset not found")
			}
			c.Set(fh.HeaderCacheControlStr, "no-cache")
			c.Set(fh.HeaderContentTypeStr, contentType)
			return c.SendBytes(body)
		}
	}
	app.Get("/", serve("index.html", "text/html; charset=utf-8"))
	app.Get("/auth/magic/callback", serve("index.html", "text/html; charset=utf-8"))
	app.Get("/assets/app.js", serve("app.js", "application/javascript; charset=utf-8"))
	app.Get("/assets/styles.css", serve("styles.css", "text/css; charset=utf-8"))
	app.Get("/favicon.svg", serve("favicon.svg", "image/svg+xml"))
}
