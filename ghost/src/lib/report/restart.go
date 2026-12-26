package report

import (
	"fmt"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

// Upgrade is what ghost upgrade reports for one host.
type Upgrade struct {
	Host string `json:"host"`
	// Release identifies a published release or local build.
	Release string `json:"release"`
	// GoHost hashes can match across an initramfs update, e.g. a CA change.
	GoHost   string `json:"gohost"`
	Previous string `json:"previous,omitempty"`
	// Initramfs is the SHA-256 of the boot file the node started from.
	Initramfs string `json:"initramfs"`
	// Kernel and PreviousKernel are SHA-256 hashes.
	Kernel         string `json:"kernel,omitempty"`
	PreviousKernel string `json:"previous_kernel,omitempty"`
	// KernelRelease and PreviousKernelRelease are kernel version strings.
	KernelRelease         string `json:"kernel_release,omitempty"`
	PreviousKernelRelease string `json:"previous_kernel_release,omitempty"`
	// Restarted is false when the node already ran these files.
	Restarted bool `json:"restarted"`
	// Times says how long the restart took.
	Times *nodeclient.RestartTimes `json:"times,omitempty"`
}

// Print says what ghost upgrade did to one host.
func (result Upgrade) Print() {
	host := result.Host
	if !result.Restarted {
		fmt.Printf("%s: already runs %s. Nothing to upgrade.\n", host, result.Release)
		return
	}
	gohost := fmt.Sprintf("GoHost %s, which was %s", Short(result.GoHost), Short(result.Previous))
	if result.GoHost == result.Previous {
		gohost = fmt.Sprintf("GoHost unchanged at %s", Short(result.GoHost))
	}
	kernel := fmt.Sprintf("kernel %s, which was %s", KernelName(result.KernelRelease, Short(result.Kernel)),
		KernelName(result.PreviousKernelRelease, Short(result.PreviousKernel)))
	if result.Kernel == result.PreviousKernel {
		kernel = fmt.Sprintf("kernel unchanged at %s", KernelName(result.KernelRelease, Short(result.Kernel)))
	}
	fmt.Printf("%s: restarted with %s: %s, and %s.\n", host, result.Release, gohost, kernel)
	if result.Times != nil {
		fmt.Printf("%s: %s.\n", host, result.Times)
	}
}

// Restart is what ghost restart reports for one host.
type Restart struct {
	Host  string                  `json:"host"`
	Times nodeclient.RestartTimes `json:"times"`
}

// Print reports one host's restart time.
func (result Restart) Print() {
	fmt.Printf("%s: %s.\n", result.Host, result.Times)
}
