//go:build linux && amd64

package benchmarks

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/ptrace"
)

func BenchmarkWatchNative(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		cmd := exec.Command("/bin/true")
		if err := cmd.Run(); err != nil {
			b.Fatalf("native /bin/true: %v", err)
		}
	}
}

func BenchmarkWatchPtraceSeccomp(b *testing.B) {
	watchBin := filepath.Join(b.TempDir(), "gbrl-watch")
	build := exec.Command("go", "build", "-o", watchBin, "../cmd/gbrl-watch")
	if out, err := build.CombinedOutput(); err != nil {
		b.Fatalf("build gbrl-watch: %v\n%s", err, out)
	}

	tr := ptrace.New()
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		sess, err := tr.Start(ctx, capture.LaunchSpec{
			Command: watchBin,
			Args:    []string{"__init", "/bin/true"},
		})
		if err != nil {
			cancel()
			b.Fatalf("Start: %v", err)
		}
		for range sess.Events() {
		}
		if err := sess.Stop(ctx); err != nil {
			cancel()
			b.Fatalf("Stop: %v", err)
		}
		if lost := sess.Lost(); lost != 0 {
			cancel()
			b.Fatalf("Lost() = %d, want 0", lost)
		}
		cancel()
	}
}
