package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
)

// Releases may set this with -ldflags '-X main.version=v1.2.3'. The executable
// digest also detects development builds and changes to build-time protection.
var version = "dev"

type versionInfo struct {
	Version       string `json:"version"`
	BuildID       string `json:"build_id"`
	Protocol      int    `json:"protocol_version"`
	RuntimeSecret bool   `json:"runtime_secret"`
}

// Capture once, before any credentials are read. Replacing the executable on
// disk must not change the identity of an already running agent.
var processVersion, processVersionError = executableVersion()

func executableVersion() (versionInfo, error) {
	v := versionInfo{Version: version, Protocol: agentProtocolVersion, RuntimeSecret: runtimeSecretSupported()}
	path, err := os.Executable()
	if err != nil {
		return v, err
	}
	if runtime.GOOS == "linux" {
		path = "/proc/self/exe"
	}
	f, err := os.Open(path)
	if err != nil {
		return v, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return v, err
	}
	v.BuildID = hex.EncodeToString(h.Sum(nil))
	return v, nil
}

func (v versionInfo) String() string {
	build := v.BuildID
	if build == "" {
		build = "unknown"
	}
	if len(build) > 12 {
		build = build[:12]
	}
	return fmt.Sprintf("%s (build %s, protocol %d, runtime/secret %t)", v.Version, build, v.Protocol, v.RuntimeSecret)
}

func sameVersion(a, b versionInfo) bool {
	return a.BuildID != "" && a == b
}

func agentVersionError(r response) error {
	if processVersionError != nil {
		return failure("agent_version_unavailable", "cannot determine this executable's build fingerprint")
	}
	if r.Version == agentProtocolVersion && r.Agent != nil && sameVersion(processVersion, r.Agent.versionInfo) {
		return nil
	}
	remote := fmt.Sprintf("unknown build (protocol %d)", r.Version)
	if r.Agent != nil {
		remote = r.Agent.versionInfo.String()
	}
	return failure("agent_version_mismatch", fmt.Sprintf("password agent version differs: CLI %s; agent %s. In your own terminal, run this executable's 'auth restart', then auth login for each required grant; or add --restart-agent to auth login/unlock to replace it during login. Replacement clears ALL cached passwords and host overrides and interrupts password delivery", processVersion, remote))
}
