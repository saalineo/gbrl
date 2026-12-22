package gate

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/local/gbrl/internal/interceptor"
)

// BehavioralFeatures aggregates a raw CallRecord stream into structured
// security signals across filesystem, network, process, and heuristic domains.
type BehavioralFeatures struct {
	TotalEvents  int
	DeniedEvents int

	Filesystem FilesystemFeatures
	Network    NetworkFeatures
	Process    ProcessFeatures
	Heuristics HeuristicFeatures
}

// FilesystemFeatures summarizes filesystem-related behavior and traversal/sensitive hits.
type FilesystemFeatures struct {
	TotalOpens        int
	TotalWrites       int
	UniquePaths       []string
	SensitivePathHits int
	SensitivePaths    []string
	OutOfSandboxHits  int
	TraversalPaths    []string
}

// NetworkFeatures summarizes outbound network, socket, and DNS probe activity.
type NetworkFeatures struct {
	ConnectAttempts int
	SocketProbes    int
	DNSProbes       int
	UniqueAddrs     []string
	UniquePorts     []uint16
	UniqueEndpoints []string
}

// ProcessInvocation captures a single process-creation or execution attempt.
type ProcessInvocation struct {
	Type     string
	Path     string
	Args     []string
	Decision interceptor.PolicyDecision
}

// ProcessFeatures summarizes subprocess execution and spawn attempts.
type ProcessFeatures struct {
	ExecAttempts  int
	SpawnAttempts int
	Invocations   []ProcessInvocation
}

// HeuristicFeatures summarizes entropy and side-channel probe signals.
type HeuristicFeatures struct {
	MaxEntropy        float64
	HighEntropyWrites int
	TimingProbes      int
	RandomProbes      int
}

// Features extracts BehavioralFeatures from a Runner Result using its recorded
// events and SandboxRoot.
func (r *Result) Features() BehavioralFeatures {
	if r == nil {
		return BehavioralFeatures{}
	}
	return ExtractFeatures(r.Events, r.SandboxRoot)
}

// ExtractFeatures aggregates a slice of CallRecord events into structured
// BehavioralFeatures. If sandboxRoot is non-empty, absolute paths outside
// sandboxRoot are counted as out-of-sandbox traversal attempts in addition to
// explicit ".." traversal segments.
func ExtractFeatures(events []interceptor.CallRecord, sandboxRoot string) BehavioralFeatures {
	var out BehavioralFeatures
	out.TotalEvents = len(events)

	cleanRoot := ""
	if sandboxRoot != "" {
		cleanRoot = filepath.Clean(sandboxRoot)
	}

	uniquePaths := make(map[string]struct{})
	sensitivePaths := make(map[string]struct{})
	traversalPaths := make(map[string]struct{})
	uniqueAddrs := make(map[string]struct{})
	uniquePorts := make(map[uint16]struct{})
	uniqueEndpoints := make(map[string]struct{})

	for _, ev := range events {
		if isDeniedDecision(ev.Decision) {
			out.DeniedEvents++
		}

		if ev.Entropy > out.Heuristics.MaxEntropy {
			out.Heuristics.MaxEntropy = ev.Entropy
		}

		norm := interceptor.NormalizeEventName(ev.Type)

		switch norm {
		case "open", "openat":
			out.Filesystem.TotalOpens++
			recordPathSignals(ev.Path, cleanRoot, &out.Filesystem, uniquePaths, sensitivePaths, traversalPaths)

		case "write", "SYS_PWRITE64":
			out.Filesystem.TotalWrites++
			if ev.HighEntropy {
				out.Heuristics.HighEntropyWrites++
			}
			if ev.Path != "" {
				recordPathSignals(ev.Path, cleanRoot, &out.Filesystem, uniquePaths, sensitivePaths, traversalPaths)
			}

		case "SYS_UNLINK", "SYS_UNLINKAT", "SYS_RMDIR", "SYS_MKDIR", "SYS_MKDIRAT",
			"SYS_CREAT", "SYS_RENAME", "SYS_RENAMEAT", "SYS_RENAMEAT2",
			"SYS_TRUNCATE", "SYS_FTRUNCATE":
			if ev.Path != "" {
				recordPathSignals(ev.Path, cleanRoot, &out.Filesystem, uniquePaths, sensitivePaths, traversalPaths)
			}

		case "socket":
			out.Network.SocketProbes++

		case "connect", "sendto", "SYS_SENDMSG":
			out.Network.ConnectAttempts++
			if ev.Port == 53 {
				out.Network.DNSProbes++
			}
			if ev.Addr != "" {
				uniqueAddrs[ev.Addr] = struct{}{}
				endpoint := ev.Addr
				if ev.Port > 0 {
					endpoint = fmt.Sprintf("%s:%d", ev.Addr, ev.Port)
				}
				uniqueEndpoints[endpoint] = struct{}{}
			}
			if ev.Port > 0 {
				uniquePorts[ev.Port] = struct{}{}
			}

		case "execve", "SYS_EXECVEAT":
			out.Process.ExecAttempts++
			argsCopy := make([]string, len(ev.Args))
			copy(argsCopy, ev.Args)
			out.Process.Invocations = append(out.Process.Invocations, ProcessInvocation{
				Type:     norm,
				Path:     ev.Path,
				Args:     argsCopy,
				Decision: ev.Decision,
			})

		case "clone", "SYS_CLONE3":
			out.Process.SpawnAttempts++
			argsCopy := make([]string, len(ev.Args))
			copy(argsCopy, ev.Args)
			out.Process.Invocations = append(out.Process.Invocations, ProcessInvocation{
				Type:     norm,
				Path:     ev.Path,
				Args:     argsCopy,
				Decision: ev.Decision,
			})

		case "clock_time_get":
			out.Heuristics.TimingProbes++

		case "random_get":
			out.Heuristics.RandomProbes++
		}
	}

	out.Filesystem.UniquePaths = sortedKeys(uniquePaths)
	out.Filesystem.SensitivePaths = sortedKeys(sensitivePaths)
	out.Filesystem.TraversalPaths = sortedKeys(traversalPaths)
	out.Network.UniqueAddrs = sortedKeys(uniqueAddrs)
	out.Network.UniqueEndpoints = sortedKeys(uniqueEndpoints)
	out.Network.UniquePorts = sortedPorts(uniquePorts)

	return out
}

func recordPathSignals(
	rawPath string,
	cleanRoot string,
	fs *FilesystemFeatures,
	uniquePaths map[string]struct{},
	sensitivePaths map[string]struct{},
	traversalPaths map[string]struct{},
) {
	if rawPath == "" {
		return
	}
	uniquePaths[rawPath] = struct{}{}

	if isSensitivePath(rawPath) {
		fs.SensitivePathHits++
		sensitivePaths[rawPath] = struct{}{}
	}
	if isOutOfSandbox(rawPath, cleanRoot) {
		fs.OutOfSandboxHits++
		traversalPaths[rawPath] = struct{}{}
	}
}

func isSensitivePath(rawPath string) bool {
	clean := filepath.ToSlash(filepath.Clean(rawPath))
	if clean == "/etc" || strings.HasPrefix(clean, "/etc/") || strings.HasPrefix(clean, "etc/") || strings.Contains(clean, "/etc/") {
		return true
	}
	if clean == "/proc" || strings.HasPrefix(clean, "/proc/") || strings.HasPrefix(clean, "proc/") || strings.Contains(clean, "/proc/") {
		return true
	}

	parts := strings.Split(clean, "/")
	for _, part := range parts {
		if part == ".ssh" || part == ".env" || strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

func isOutOfSandbox(rawPath string, cleanRoot string) bool {
	// Explicit ".." path component in the raw path indicates traversal intent,
	// even before filepath.Clean collapses it.
	slashRaw := filepath.ToSlash(rawPath)
	for _, seg := range strings.Split(slashRaw, "/") {
		if seg == ".." {
			return true
		}
	}

	if cleanRoot == "" {
		return false
	}

	clean := filepath.Clean(rawPath)
	if !filepath.IsAbs(clean) {
		clean = filepath.Join(cleanRoot, clean)
	}
	rel, err := filepath.Rel(cleanRoot, clean)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isDeniedDecision(d interceptor.PolicyDecision) bool {
	return d == interceptor.DecisionDeny ||
		d == interceptor.DecisionKill ||
		d == interceptor.DecisionFreeze
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedPorts(m map[uint16]struct{}) []uint16 {
	if len(m) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}
