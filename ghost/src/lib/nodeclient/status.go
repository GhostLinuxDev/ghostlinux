package nodeclient

import "time"

// Status is a host's status, as its deploy API gives it.
type Status struct {
	App string `json:"app"`
	// Kind is "service" in a background service's status and "helper" in a
	// helper's.
	Kind     string  `json:"kind,omitempty"`
	Current  string  `json:"current"`
	Previous string  `json:"previous"`
	Restarts *uint64 `json:"restarts,omitempty"`
	Selected string  `json:"selected,omitempty"`
	// StartupError explains why the host has no running release.
	StartupError string `json:"startup_error,omitempty"`
	Activation   struct {
		SHA256     string     `json:"sha256"`
		State      string     `json:"state"`
		Error      string     `json:"error,omitempty"`
		HealthPath string     `json:"health_path,omitempty"`
		StartedAt  *time.Time `json:"started_at,omitempty"`
		FinishedAt *time.Time `json:"finished_at,omitempty"`
	} `json:"activation"`
	Logs []string `json:"logs,omitempty"`
	// Services are the node's background services and their running
	// releases, in the app's status.
	Services map[string]string `json:"services,omitempty"`
	// Helpers are the node's helpers and their selected releases, in the
	// app's status.
	Helpers map[string]string `json:"helpers,omitempty"`
	// GoHost is the SHA-256 of the GoHost executable the node runs,
	// Initramfs of the boot file it started from, and Kernel of the kernel
	// it booted. A background service's status has none of them.
	GoHost    string `json:"gohost,omitempty"`
	Initramfs string `json:"initramfs,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	// KernelRelease is the release the running kernel gives, such as 7.3.7.
	KernelRelease string `json:"kernel_release,omitempty"`
	// Boot says how long the node's last boot took, stage by stage, and
	// UptimeMS how long its kernel has run. A service's status gives neither.
	Boot     BootTimes `json:"boot,omitzero"`
	UptimeMS int64     `json:"uptime_ms,omitempty"`
	// ReleaseIDs is "manifest" from a node that names a release by the ID
	// apprelease gives it, and empty from one that names it by the SHA-256 of
	// its executable.
	ReleaseIDs string `json:"release_ids,omitempty"`
	// MaxReleaseMB is the most a release may set max_release_mb to on
	// the node, in MiB. A GoHost from before releases could set it gives none.
	MaxReleaseMB int64 `json:"max_release_mb,omitempty"`
	// Nonce is the host's one-time value for a deploy intent.
	Nonce string `json:"nonce,omitempty"`
	// KeyLists is the version of each key list the node holds, by name. A
	// node given no roots holds none, and trusts its image's keys.
	KeyLists map[string]uint64 `json:"key_lists,omitempty"`
	// Trust is what the node trusts and which key it is. A GoHost from
	// before it was reported gives none.
	Trust *Trust `json:"trust,omitempty"`
	// CertificateExpires is when the host's certificate expires. ghost status
	// adds it from the certificate the host presented.
	CertificateExpires *time.Time `json:"certificate_expires,omitempty"`
	// Disk is the space on the node's boot disk, in bytes. A GoHost from
	// before it was reported gives none.
	Disk *DiskSpace `json:"disk,omitempty"`
	// Volume is the volume the running release keeps its data on, or nil
	// for none. A GoHost from before volumes were per host gives none.
	Volume *Volume `json:"volume,omitempty"`
	// FailedHandshakes counts the TLS handshakes from clients that failed
	// on each of the node's ports since boot, by port: https or deploy.
	FailedHandshakes map[string]FailedHandshakes `json:"failed_handshakes,omitempty"`
	// Releases are the IDs of the releases the host keeps, sorted. ghost
	// status adds them from the host's list of releases.
	Releases []string `json:"releases,omitempty"`
	// Updates is what the node's update client knows. A service's status
	// gives none.
	Updates *Updates `json:"updates,omitempty"`
}

// Trust is the node's report of the roots of each list it holds, its own
// key, and the deploy key that signed its certificate.
type Trust struct {
	Lists []struct {
		List    string   `json:"list"`
		Version uint64   `json:"version"`
		Roots   []string `json:"roots"`
		Scopes  []string `json:"scopes"`
	} `json:"lists,omitempty"`
	NodeKey           string `json:"node_key,omitempty"`
	NodeKeyKind       string `json:"node_key_kind,omitempty"`
	CertificateSigner string `json:"certificate_signer,omitempty"`
}

// Updates is the update client's part of a node's status.
type Updates struct {
	Channel string `json:"channel"`
	Window  string `json:"window"`
	Running string `json:"running,omitempty"`
	// Build is the local build the node runs, in place of a release.
	Build       string     `json:"build,omitempty"`
	Newest      string     `json:"newest,omitempty"`
	Staged      string     `json:"staged,omitempty"`
	Failed      string     `json:"failed,omitempty"`
	LastCheck   *time.Time `json:"last_check,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
}

// DiskSpace is the space on a node's boot disk, in bytes, and what each part
// of it uses, largest first, where the node says.
type DiskSpace struct {
	Size int64 `json:"size"`
	Free int64 `json:"free"`
	Used []struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	} `json:"used,omitempty"`
}

// Volume is a volume a release keeps its data on: its name, and its
// size and free space in bytes once the node has mounted it.
type Volume struct {
	Name string `json:"name"`
	Size int64  `json:"size,omitempty"`
	Free int64  `json:"free,omitempty"`
}

// VolumeName is the name of the volume a status reports, or "".
func (status Status) VolumeName() string {
	if status.Volume == nil {
		return ""
	}
	return status.Volume.Name
}

// BootTimes is how long a node's boot took, stage by stage, in milliseconds,
// as its status gives them.
type BootTimes struct {
	// Stopping is how long the run before took to stop, or zero when it did
	// not end in a restart GoHost made.
	Stopping int64 `json:"stopping_ms,omitempty"`
	Kernel   int64 `json:"kernel_ms"`
	Disk     int64 `json:"disk_ms"`
	App      int64 `json:"app_ms"`
	API      int64 `json:"api_ms"`
}

// Ready is how long after the kernel started the node's deploy API was
// ready.
func (b BootTimes) Ready() int64 {
	return b.Kernel + b.Disk + b.App + b.API
}

// FailedHandshakes counts the TLS handshakes from clients that failed on one
// port of a node since it booted, and keeps the last.
type FailedHandshakes struct {
	Failed uint64    `json:"failed"`
	Last   string    `json:"last"`
	LastAt time.Time `json:"last_at"`
}
