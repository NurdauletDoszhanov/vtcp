// Package v1alpha1 embeds the canonical Open Operational Contract (OOC)
// Draft 2020-12 JSON Schemas for compile-time availability in Go services.
package v1alpha1

import "embed"

//go:embed *.json
var Schemas embed.FS
