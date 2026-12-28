package nodeclient

import "time"

// Status is a host's status, as its deploy API gives it.
type Status struct {
	App string `json:"app"`
	// Kind is "service" or "helper" for non-app releases.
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
	// Services maps service names to running releases.
	Services map[string]string `json:"services,omitempty"`
	// Helpers maps helper names to selected releases.
	Helpers map[string]string `json:"helpers,omitempty"`
	// Running binary and boot file hashes (SHA-256), omitted for services.
	GoHost    string `json:"gohost,omitempty"`
	Initramfs string `json:"initramfs,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	// KernelRelease is the release the running kernel gives, such as 7.3.7.
	KernelRelease string `json:"kernel_release,omitempty"`
	// Services omit boot timings and kernel uptime.
	Boot     BootTimes `json:"boot,omitzero"`
	UptimeMS int64     `json:"uptime_ms,omitempty"`
	// ReleaseIDs is "manifest" or empty for legacy executable hashes.
	ReleaseIDs string `json:"release_ids,omitempty"`
	// MaxReleaseMB caps max_release_mb in MiB on supported nodes.
	MaxReleaseMB int64 `json:"max_release_mb,omitempty"`
	// Nonce is the host's one-time value for a deploy intent.
	Nonce string `json:"nonce,omitempty"`
	// KeyLists maps names to versions. Rootless nodes trust image keys.
	KeyLists map[string]uint64 `json:"key_lists,omitempty"`
	// Older nodes omit Trust.
	Trust *Trust `json:"trust,omitempty"`
	// ghost status reads CertificateExpires from the peer certificate.
	CertificateExpires *time.Time `json:"certificate_expires,omitempty"`
	// Disk reports boot disk bytes when supported.
	Disk *DiskSpace `json:"disk,omitempty"`
	// Volume is nil if absent or unsupported.
	Volume *Volume `json:"volume,omitempty"`
	// Sorted stored release IDs. Older managers omit this field.
	Releases []string `json:"releases,omitempty"`
	// Services omit Updates.
	Updates *Updates `json:"updates,omitempty"`
}

// Trust identifies list roots, the node key and its certificate signer.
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

// DiskSpace reports boot disk usage in bytes, largest components first.
type DiskSpace struct {
	Size int64 `json:"size"`
	Free int64 `json:"free"`
	Used []struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	} `json:"used,omitempty"`
}

// Volume reports the name and, once mounted, capacity and free bytes.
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

// BootTimes reports boot stage durations in milliseconds.
type BootTimes struct {
	// Stopping is zero unless GoHost initiated the last restart.
	Stopping int64 `json:"stopping_ms,omitempty"`
	Kernel   int64 `json:"kernel_ms"`
	Disk     int64 `json:"disk_ms"`
	App      int64 `json:"app_ms"`
	API      int64 `json:"api_ms"`
}

// Ready measures time from kernel start to deploy API readiness.
func (b BootTimes) Ready() int64 {
	return b.Kernel + b.Disk + b.App + b.API
}
