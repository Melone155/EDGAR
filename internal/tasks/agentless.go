package tasks

import (
	"encoding/json"
	"fmt"
)

// Schritttypen, die der Server auf agentlosen Linux-Geräten per SSH ausführt
// (internal/server/agentless). Alles andere braucht den Agenten.
var agentlessTypes = map[string]bool{
	"file.download": true, "file.delete": true, "file.copy": true,
	"script.shell": true, "exe.run": true,
	"apt.install": true, "apt.remove": true, "deb.install": true,
	"service.control": true, "reboot.request": true,
	"updates.scan": true, "updates.install": true,
	"var.set": true, "if": true, "group": true,
}

// AgentlessConditions: Bedingungen für "if" auf agentlosen Geräten.
var AgentlessConditions = map[string]bool{
	"file.exists": true, "dir.exists": true, "software.installed": true, "os.is": true,
	"arch.is": true, "freespace.gte": true, "var.equals": true,
}

// CheckAgentless prüft, ob alle aktivierten Schritte ohne Agent ausführbar
// sind. Die Fehlermeldung nennt den ersten Schritt, der es nicht ist.
func CheckAgentless(steps []Step) error {
	for _, s := range steps {
		if !s.Enabled && s.Type != "group" {
			continue
		}
		if !agentlessTypes[s.Type] {
			label := s.Type
			if t, ok := Lookup(s.Type); ok {
				label = t.Label
			}
			return fmt.Errorf("Schritt „%s“ geht nur mit Agent", label)
		}
		var p struct {
			RunAs     string `json:"runAs"`
			Condition string `json:"condition"`
		}
		_ = json.Unmarshal(s.Params, &p)
		if p.RunAs == "user" {
			return fmt.Errorf("„Ausführen als angemeldeter Benutzer“ geht nur mit Agent")
		}
		if s.Type == "if" && !AgentlessConditions[p.Condition] {
			return fmt.Errorf("Bedingung %q geht nur mit Agent", p.Condition)
		}
		if err := CheckAgentless(s.Then); err != nil {
			return err
		}
		if err := CheckAgentless(s.Else); err != nil {
			return err
		}
	}
	return nil
}
