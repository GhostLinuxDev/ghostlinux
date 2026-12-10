package updates

import (
	"encoding/json"
	"net/http"
	"strings"
)

// feed is the feed the handlers serve, set by Configure at startup.
var feed *Feed

// Configure sets the feed the handlers serve.
func Configure(f *Feed) {
	feed = f
}

// Register adds the update routes to mux.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /channels/{file}", HandleChannel)
	mux.HandleFunc("GET /{tag}/{file}", HandleReleaseFile)
	mux.HandleFunc("GET /releases.json", HandleReleases)
	mux.HandleFunc("GET /status.json", HandleStatus)
}

// HandleChannel serves a channel file, such as stable.json.
func HandleChannel(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("file"), ".json")
	served := feed.channel(name)
	if !ok || served == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, served.data)
}

// HandleReleaseFile serves a checked release's manifest, and redirects to
// the upstream for a file the manifest names.
func HandleReleaseFile(w http.ResponseWriter, r *http.Request) {
	tag, name := r.PathValue("tag"), r.PathValue("file")
	held := feed.manifest(tag)
	if held == nil {
		http.NotFound(w, r)
		return
	}
	if name == "manifest.json" {
		writeJSON(w, held.data)
		return
	}
	_, ok := held.manifest.File(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// The tag and name are ones the manifest holds, not what the client
	// sent, so the redirect can go only to the upstream's own files.
	w.Header().Set("Cache-Control", "public, max-age=300")
	http.Redirect(w, r, feed.Upstream+"/"+held.manifest.Version.Tag()+"/"+name, http.StatusFound)
}

// HandleReleases lists the releases the feed checked.
func HandleReleases(w http.ResponseWriter, r *http.Request) {
	data, err := json.MarshalIndent(feed.Releases(), "", "  ")
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, data)
}

// HandleStatus says when the feed last read its upstream and what each
// channel names.
func HandleStatus(w http.ResponseWriter, r *http.Request) {
	data, err := json.MarshalIndent(feed.Status(), "", "  ")
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, data)
}

func writeJSON(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "public, max-age=60")
	}
	w.Write(data)
}
