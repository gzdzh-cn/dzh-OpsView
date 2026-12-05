package saasintegration

import (
	"context"
	"regexp"
	"strings"
	"unicode"
)

const DatabaseNoteScope = "site.database.note"

var databaseNotePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/note-requests/([a-f0-9]{32})$")

type DatabaseNoteSpec struct {
	Version int     `json:"resource_version"`
	Note    *string `json:"note"`
}

func (s DatabaseNoteSpec) Valid() bool {
	return s.Version > 0 && s.Note != nil && len(*s.Note) <= 1000 && strings.IndexFunc(*s.Note, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r'
	}) == -1
}

type DatabaseNoteReceipt struct {
	Node        string `json:"node_id"`
	Site        string `json:"site_id"`
	Request     string `json:"request_id"`
	BaseVersion int    `json:"base_resource_version"`
	Version     int    `json:"resource_version"`
}

type DatabaseNoteBackend func(context.Context, ActivationKey, string, []string, *DatabaseNoteSpec, string, func() bool) (DatabaseNoteReceipt, error)
