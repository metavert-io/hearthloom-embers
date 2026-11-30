// Package web holds the site's page templates and static files. Every
// page is one template in templates/ rendered inside layout.html; all the
// styling is static/style.css. A design pass restyles these files only.
package web

import "embed"

// Templates are the page templates.
//
//go:embed templates/*.html
var Templates embed.FS

// Static are the files served under /assets/.
//
//go:embed static/*
var Static embed.FS
