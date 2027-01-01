// SPDX-License-Identifier: MIT
// eBPF tracepoints + LSM hooks scoped by cgroup v2 for gbrl-watch.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define GBRL_PATH_MAX 256
#define GBRL_ARGS_MAX 256
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

enum gbrl_event_type {
	GBRL_EVT_OPENAT  = 1,
	GBRL_EVT_OPENAT2 = 2,
	GBRL_EVT_EXECVE  = 3,
	GBRL_EVT_CONNECT = 4,
	GBRL_EVT_SOCKET  = 5,
	GBRL_EVT_IOCTL   = 6,
};

struct gbrl_event {
	__u64 timestamp_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 tid;
	__u32 ppid;
	__u32 event_type;
	__u64 flags;
	__u16 port;
	__u16 family;
	__u32 addr4;
	__u8  addr6[16];
	__s32 decision;
	char  comm[16];
	char  path[GBRL_PATH_MAX];
	char  args[GBRL_ARGS_MAX];
};

struct policy_flags {
	__u8 enforce;
	__u8 block_connect;
	__u8 block_uring;
	__u8 reserved;
};

struct path_key {
	char path[GBRL_PATH_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); /* 1 MiB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} target_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct policy_flags);
} deny_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct path_key);
	__type(value, __u8);
} deny_paths SEC(".maps");

/* Tracepoint syscall entry context layout on x86_64 / arm64. */
struct trace_event_raw_sys_enter {
	__u16 common_type;
	__u8  common_flags;
	__u8  common_preempt_count;
	__s32 common_pid;
	__s64 id;
	__u64 args[6];
};

static __always_inline int is_target_cgroup(__u64 *cgid_out)
{
	__u64 cgid = bpf_get_current_cgroup_id();
	*cgid_out = cgid;
	__u8 *active = bpf_map_lookup_elem(&target_cgroups, &cgid);
	return active != NULL && *active != 0;
}

static __always_inline struct gbrl_event *reserve_event(__u64 cgid, __u32 type)
{
	struct gbrl_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return NULL;
	__builtin_memset(e, 0, sizeof(*e));
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	e->timestamp_ns = bpf_ktime_get_ns();
	e->cgroup_id = cgid;
	e->pid = (__u32)(pid_tgid >> 32);
	e->tid = (__u32)pid_tgid;
	e->event_type = type;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	return e;
}

SEC("tp/syscalls/sys_enter_openat")
int tp_sys_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_OPENAT);
	if (!e)
		return 0;

	const char *filename = (const char *)ctx->args[1];
	e->flags = ctx->args[2];
	bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_openat2")
int tp_sys_enter_openat2(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_OPENAT2);
	if (!e)
		return 0;

	const char *filename = (const char *)ctx->args[1];
	bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int tp_sys_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_EXECVE);
	if (!e)
		return 0;

	const char *filename = (const char *)ctx->args[0];
	bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);

	const char *const *argv = (const char *const *)ctx->args[1];
	const char *arg0 = NULL;
	if (argv && bpf_probe_read_user(&arg0, sizeof(arg0), &argv[0]) == 0 && arg0) {
		bpf_probe_read_user_str(&e->args, sizeof(e->args), arg0);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_CONNECT);
	if (!e)
		return 0;

	struct sockaddr_in sa4 = {};
	const void *uservaddr = (const void *)ctx->args[1];
	__u32 addrlen = (__u32)ctx->args[2];

	if (addrlen >= sizeof(sa4) && bpf_probe_read_user(&sa4, sizeof(sa4), uservaddr) == 0) {
		e->family = sa4.sin_family;
		if (sa4.sin_family == AF_INET) {
			e->port = bpf_ntohs(sa4.sin_port);
			e->addr4 = sa4.sin_addr.s_addr;
		} else if (sa4.sin_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
			struct sockaddr_in6 sa6 = {};
			if (bpf_probe_read_user(&sa6, sizeof(sa6), uservaddr) == 0) {
				e->port = bpf_ntohs(sa6.sin6_port);
				__builtin_memcpy(e->addr6, &sa6.sin6_addr, 16);
			}
		}
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_socket")
int tp_sys_enter_socket(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_SOCKET);
	if (!e)
		return 0;

	e->family = (__u16)ctx->args[0];
	e->flags = ctx->args[1]; /* socket type */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_ioctl")
int tp_sys_enter_ioctl(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct gbrl_event *e = reserve_event(cgid, GBRL_EVT_IOCTL);
	if (!e)
		return 0;

	e->flags = ctx->args[1]; /* ioctl request cmd */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* Optional eBPF LSM hooks for balanced/strict in-kernel enforcement. */
SEC("lsm/file_open")
int lsm_file_open(void *file)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct policy_flags *cfg = bpf_map_lookup_elem(&deny_config, &cgid);
	if (!cfg || !cfg->enforce)
		return 0;

	(void)file;
	return 0;
}

SEC("lsm/bprm_check_security")
int lsm_bprm_check_security(void *bprm)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct policy_flags *cfg = bpf_map_lookup_elem(&deny_config, &cgid);
	if (!cfg || !cfg->enforce)
		return 0;

	(void)bprm;
	return 0;
}

SEC("lsm/socket_connect")
int lsm_socket_connect(void *sock, void *address, int addrlen)
{
	__u64 cgid = 0;
	if (!is_target_cgroup(&cgid))
		return 0;

	struct policy_flags *cfg = bpf_map_lookup_elem(&deny_config, &cgid);
	if (!cfg || !cfg->enforce || !cfg->block_connect)
		return 0;

	(void)sock;
	(void)address;
	(void)addrlen;
	return -EACCES;
}
