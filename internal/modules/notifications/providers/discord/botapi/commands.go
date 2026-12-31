package botapi

import (
	"context"
	"net/http"
)

const (
	commandName = "vigia"
	subLink     = "ligar"
	subStop     = "parar"
	subStatus   = "estado"
	optionCode  = "codigo"
)

// commands is every command of the application. A server installs it
// (integration type 0); it works in servers (0) and with the bot in private (1).
var commands = []map[string]any{{
	"name":              commandName,
	"description":       "Alertas do Vigia",
	"type":              1,
	"integration_types": []int{0},
	"contexts":          []int{0, 1},
	"options": []map[string]any{
		{"type": 1, "name": subLink, "description": "Ligar esta conta ou este canal ao Vigia", "options": []map[string]any{
			{"type": 3, "name": optionCode, "description": "O código que o Vigia mostra", "required": true, "max_length": 100},
		}},
		{"type": 1, "name": subStop, "description": "Deixar de receber alertas"},
		{"type": 1, "name": subStatus, "description": "Ver o que está ligado"},
	},
}}

// RegisterCommands replaces the global commands of the application. Doing it
// again changes nothing.
func (s *Sender) RegisterCommands(ctx context.Context) error {
	_, err := s.call(ctx, http.MethodPut, "/applications/"+s.cfg.ApplicationID+"/commands", commands)
	return err
}
