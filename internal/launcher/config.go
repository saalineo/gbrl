package launcher

// Config configures how a tracee process is launched.
type Config struct {
	Args           []string
	WorkDir        string
	IsolateMount   bool
	IsolateNetwork bool
	IsolatePID     bool
}
