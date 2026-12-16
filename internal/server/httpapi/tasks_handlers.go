package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/Melone155/EDGAR/internal/server/jobs"
	"github.com/Melone155/EDGAR/internal/server/repo"
	"github.com/Melone155/EDGAR/internal/server/taskstore"
	"github.com/Melone155/EDGAR/internal/tasks"
)

func (s *Server) registerTaskRoutes(mux *http.ServeMux) {
	if s.Tasks == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/task-step-types", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"items": tasks.Registry, "conditions": tasks.Conditions})
	}))
	mux.HandleFunc("GET /api/v1/tasks", s.requireAuth(s.handleListTasks))
	mux.HandleFunc("POST /api/v1/tasks", s.requireAuth(s.handleCreateTask))
	mux.HandleFunc("GET /api/v1/tasks/{id}", s.requireAuth(s.handleGetTask))
	mux.HandleFunc("PUT /api/v1/tasks/{id}/draft", s.requireAuth(s.handleSaveDraft))
	mux.HandleFunc("POST /api/v1/tasks/{id}/archive", s.requireAuth(s.handleArchiveTask))
	mux.HandleFunc("GET /api/v1/task-versions/{id}", s.requireAuth(s.handleGetVersion))
	mux.HandleFunc("POST /api/v1/task-versions/{id}/{action}", s.requireAuth(s.handleVersionAction))
	mux.HandleFunc("GET /api/v1/task-versions/{id}/export", s.requireAuth(s.handleExportVersion))
	mux.HandleFunc("POST /api/v1/tasks/import", s.requireAuth(s.handleImportTask))

	mux.HandleFunc("GET /api/v1/bundles", s.requireAuth(s.handleListBundles))
	mux.HandleFunc("POST /api/v1/bundles", s.requireAuth(s.handleSaveBundle))
	mux.HandleFunc("GET /api/v1/bundles/{id}", s.requireAuth(s.handleGetBundle))
	mux.HandleFunc("PUT /api/v1/bundles/{id}", s.requireAuth(s.handleSaveBundle))
	mux.HandleFunc("POST /api/v1/bundles/{id}/archive", s.requireAuth(s.handleArchiveBundle))
	mux.HandleFunc("POST /api/v1/bundles/{id}/run", s.requireAuth(s.handleRunBundle))

	mux.HandleFunc("GET /api/v1/repo", s.requireAuth(s.handleListRepo))
	mux.HandleFunc("POST /api/v1/repo", s.requireAuth(s.handleUploadRepo))
	mux.HandleFunc("DELETE /api/v1/repo/{sha}", s.requireAuth(s.handleDeleteRepo))
	mux.HandleFunc("GET /api/v1/repo/{sha}/download", s.requireAuth(s.handleDownloadRepo))

	mux.HandleFunc("POST /api/v1/jobs", s.requireAuth(s.handleCreateJob))
	mux.HandleFunc("GET /api/v1/jobs", s.requireAuth(s.handleListJobs))
	mux.HandleFunc("GET /api/v1/jobs/{id}", s.requireAuth(s.handleGetJob))
	mux.HandleFunc("GET /api/v1/executions/{id}", s.requireAuth(s.handleGetExecution))
	mux.HandleFunc("POST /api/v1/executions/{id}/cancel", s.requireAuth(s.handleCancelExecution))
	mux.HandleFunc("GET /api/v1/devices/{id}/executions", s.requireAuth(s.handleDeviceExecutions))
}

// taskError übersetzt Fehler der Aufgabenverwaltung.
func (s *Server) taskError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *tasks.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, r, http.StatusBadRequest, "invalid_steps", ve.Error())
	case errors.Is(err, taskstore.ErrBadInput), errors.Is(err, taskstore.ErrMissingFile):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, taskstore.ErrNameTaken):
		writeError(w, r, http.StatusConflict, "name_taken", err.Error())
	case errors.Is(err, taskstore.ErrWrongStatus):
		writeError(w, r, http.StatusConflict, "wrong_status", err.Error())
	case errors.Is(err, taskstore.ErrNotFound), errors.Is(err, jobs.ErrNotFound), errors.Is(err, repo.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, repo.ErrInUse), errors.Is(err, jobs.ErrNotCancelable), errors.Is(err, jobs.ErrNotRunnable):
		writeError(w, r, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, jobs.ErrNoDevices), errors.Is(err, jobs.ErrTooMany), errors.Is(err, repo.ErrBadName), errors.Is(err, jobs.ErrBundleIncomplete):
		writeError(w, r, http.StatusBadRequest, "bad_request", err.Error())
	default:
		// Validierungsfehler ohne eigenen Typ (z. B. "keine Schritte")
		if err != nil && (err.Error() == "die Aufgabe enthält keine Schritte" || err.Error() == "mindestens eine Plattform auswählen") {
			writeError(w, r, http.StatusBadRequest, "invalid_steps", err.Error())
			return
		}
		s.internalError(w, r, err)
	}
}

type taskInput struct {
	taskstore.Meta
	Steps   []tasks.Step `json:"steps"`
	Comment string       `json:"comment"`
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	list, err := s.Tasks.List(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var in taskInput
	if !readJSON(w, r, &in) {
		return
	}
	t, err := s.Tasks.Create(r.Context(), actor(r), in.Meta, in.Steps)
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.Tasks.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	vs, err := s.Tasks.Versions(r.Context(), t.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task": t, "versions": vs})
}

func (s *Server) handleSaveDraft(w http.ResponseWriter, r *http.Request) {
	var in taskInput
	if !readJSON(w, r, &in) {
		return
	}
	v, err := s.Tasks.SaveDraft(r.Context(), actor(r), r.PathValue("id"), in.Meta, in.Steps, in.Comment)
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleArchiveTask(w http.ResponseWriter, r *http.Request) {
	if err := s.Tasks.Archive(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.taskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetVersion(w http.ResponseWriter, r *http.Request) {
	v, err := s.Tasks.Version(r.Context(), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleVersionAction(w http.ResponseWriter, r *http.Request) {
	id, a := r.PathValue("id"), actor(r)
	var err error
	switch r.PathValue("action") {
	case "test":
		err = s.Tasks.ToTest(r.Context(), a, id)
	case "release":
		err = s.Tasks.Release(r.Context(), a, id)
	case "reject":
		err = s.Tasks.Reject(r.Context(), a, id)
	default:
		writeError(w, r, http.StatusNotFound, "not_found", "unbekannte Aktion")
		return
	}
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// exportFormat ist das Austauschformat für Aufgaben (eigenes Format).
type exportFormat struct {
	Format   string           `json:"format"` // "edgar-task/1"
	Name     string           `json:"name"`
	Folder   string           `json:"folder"`
	Desc     string           `json:"description"`
	Platform []tasks.Platform `json:"platforms"`
	Steps    []tasks.Step     `json:"steps"`
	Files    []repo.File      `json:"files"` // nur Metadaten; Dateien separat übertragen
}

func (s *Server) handleExportVersion(w http.ResponseWriter, r *http.Request) {
	v, err := s.Tasks.Version(r.Context(), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	t, err := s.Tasks.Get(r.Context(), v.TaskID)
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	ex := exportFormat{Format: "edgar-task/1", Name: t.Name, Folder: t.Folder, Desc: t.Description, Platform: t.Platforms, Steps: v.Steps, Files: []repo.File{}}
	for _, sha := range v.Files {
		if f, err := s.Repo.Get(r.Context(), sha); err == nil {
			ex.Files = append(ex.Files, *f)
		}
	}
	w.Header().Set("Content-Disposition", `attachment; filename="aufgabe-`+strconv.Itoa(v.Version)+`.json"`)
	writeJSON(w, http.StatusOK, ex)
}

func (s *Server) handleImportTask(w http.ResponseWriter, r *http.Request) {
	var ex exportFormat
	if !readJSON(w, r, &ex) {
		return
	}
	if ex.Format != "edgar-task/1" {
		writeError(w, r, http.StatusBadRequest, "bad_format", "unbekanntes Format (erwartet edgar-task/1)")
		return
	}
	t, err := s.Tasks.Create(r.Context(), actor(r), taskstore.Meta{Name: ex.Name, Folder: ex.Folder, Description: ex.Desc, Platforms: ex.Platform}, ex.Steps)
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

// ---- Repository ----------------------------------------------------------------------

func (s *Server) handleListRepo(w http.ResponseWriter, r *http.Request) {
	list, err := s.Repo.List(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

// handleUploadRepo: multipart mit "folder", "description" (optional, vor
// der Datei) und "file".
func (s *Server) handleUploadRepo(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Hour))
	r.Body = http.MaxBytesReader(w, r.Body, repo.MaxFileSize+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "bad_request", "multipart/form-data erwartet")
		return
	}
	var folder, desc string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "bad_request", "Upload unvollständig")
			return
		}
		switch part.FormName() {
		case "folder", "description":
			b, _ := io.ReadAll(io.LimitReader(part, 2000))
			if part.FormName() == "folder" {
				folder = string(b)
			} else {
				desc = string(b)
			}
		case "file":
			f, err := s.Repo.Upload(r.Context(), actor(r), part.FileName(), folder, desc, part)
			if err != nil {
				s.taskError(w, r, err)
				return
			}
			writeJSON(w, http.StatusCreated, f)
			return
		}
	}
	writeError(w, r, http.StatusBadRequest, "bad_request", "Feld \"file\" fehlt")
}

func (s *Server) handleDeleteRepo(w http.ResponseWriter, r *http.Request) {
	if err := s.Repo.Delete(r.Context(), actor(r), r.PathValue("sha")); err != nil {
		s.taskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDownloadRepo(w http.ResponseWriter, r *http.Request) {
	f, err := s.Repo.Get(r.Context(), r.PathValue("sha"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	path, _ := s.Repo.Path(f.SHA256)
	fh, err := os.Open(path)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	defer fh.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	// FormatMediaType maskiert Sonderzeichen und kodiert Umlaute nach RFC 2231.
	cd := mime.FormatMediaType("attachment", map[string]string{"filename": f.Name})
	if cd == "" {
		cd = `attachment; filename="download.bin"`
	}
	w.Header().Set("Content-Disposition", cd)
	http.ServeContent(w, r, f.Name, f.UploadedAt, fh)
}

// ---- Aufträge --------------------------------------------------------------------------

func (s *Server) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var in jobs.CreateInput
	if !readJSON(w, r, &in) {
		return
	}
	res, err := s.Jobs.Create(r.Context(), actor(r), in)
	if errors.Is(err, jobs.ErrNoneAccepted) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "none_accepted", "message": err.Error()}, "rejected": res.Rejected})
		return
	}
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	if s.OnJobsCreated != nil {
		ids := make([]string, 0, len(in.DeviceIDs))
		ids = append(ids, in.DeviceIDs...)
		go s.OnJobsCreated(ids)
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.Jobs.ListJobs(r.Context(), limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	list, err := s.Jobs.JobExecutions(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleDeviceExecutions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Jobs.DeviceExecutions(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGetExecution(w http.ResponseWriter, r *http.Request) {
	e, logs, steps, err := s.Jobs.Execution(r.Context(), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"execution": e, "logs": logs, "steps": json.RawMessage(nonNil(steps))})
}

func nonNil(b []byte) []byte {
	if len(b) == 0 {
		return []byte("[]")
	}
	return b
}

func (s *Server) handleCancelExecution(w http.ResponseWriter, r *http.Request) {
	dev, running, err := s.Jobs.Cancel(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	if running {
		if s.OnCancelRunning == nil || !s.OnCancelRunning(dev, r.PathValue("id")) {
			writeError(w, r, http.StatusConflict, "offline", "Ausführung läuft, aber das Gerät ist nicht verbunden – Abbruch nicht möglich")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "Abbruch an das Gerät gesendet"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Aufgabenpakete ---------------------------------------------------------------------

func (s *Server) handleListBundles(w http.ResponseWriter, r *http.Request) {
	list, err := s.Tasks.Bundles(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGetBundle(w http.ResponseWriter, r *http.Request) {
	b, err := s.Tasks.Bundle(r.Context(), r.PathValue("id"))
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleSaveBundle(w http.ResponseWriter, r *http.Request) {
	var in taskstore.BundleInput
	if !readJSON(w, r, &in) {
		return
	}
	var b *taskstore.Bundle
	var err error
	if id := r.PathValue("id"); id != "" {
		b, err = s.Tasks.UpdateBundle(r.Context(), actor(r), id, in)
	} else {
		b, err = s.Tasks.CreateBundle(r.Context(), actor(r), in)
	}
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleArchiveBundle(w http.ResponseWriter, r *http.Request) {
	if err := s.Tasks.ArchiveBundle(r.Context(), actor(r), r.PathValue("id")); err != nil {
		s.taskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRunBundle(w http.ResponseWriter, r *http.Request) {
	var in jobs.CreateInput
	if !readJSON(w, r, &in) {
		return
	}
	res, err := s.Jobs.CreateBundle(r.Context(), actor(r), r.PathValue("id"), in)
	if errors.Is(err, jobs.ErrNoneAccepted) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "none_accepted", "message": err.Error()}, "rejected": res.Rejected})
		return
	}
	if err != nil {
		s.taskError(w, r, err)
		return
	}
	if s.OnJobsCreated != nil {
		go s.OnJobsCreated(append([]string(nil), in.DeviceIDs...))
	}
	writeJSON(w, http.StatusCreated, res)
}
