// Package safedir legt unter Windows Ordner an, denen der als SYSTEM laufende
// Agent vertrauen darf.
//
// In C:\ProgramData darf jeder Benutzer Ordner anlegen. Ein vorab angelegter
// Ordner gehört dann diesem Benutzer, und er könnte dem Agenten eigene
// Zustandsdateien oder Verknüpfungen unterschieben. Deshalb wird jeder Ordner
// entweder neu und sofort mit den richtigen Rechten angelegt oder geprüft:
// Gehört er nicht SYSTEM/Administratoren oder ist er eine Verknüpfung, wird er
// beiseite geschoben und nicht verwendet.
//
// Unter Linux und macOS liegen die Daten in Ordnern, in denen nur root
// schreiben darf, dort ist nichts davon nötig.
package safedir
