#!/usr/bin/env python3
"""Small API backports needed by the EurekaV3 BPF/KernelSU-Next merge on R15."""
import sys

root = sys.argv[1].rstrip('/')

def edit(path, old, new, count=1):
    p = f'{root}/{path}'
    s = open(p).read()
    if new in s:
        return
    assert s.count(old) >= 1, f'anchor not found in {path}: {old[:60]!r}'
    s = s.replace(old, new, count)
    open(p, 'w').write(s)
    print(f'[*] {path}: patched')

# 2) F_SEAL_FUTURE_WRITE (used by the newer mm/shmem.c)
edit('include/uapi/linux/fcntl.h',
     '#define F_SEAL_WRITE\t0x0008\t/* prevent writes */',
     '#define F_SEAL_WRITE\t0x0008\t/* prevent writes */\n#define F_SEAL_FUTURE_WRITE\t0x0010\t/* prevent future writes while mapped */')

# 3) kvmalloc_array / kvcalloc
edit('include/linux/mm.h',
     '''static inline void *kvzalloc(size_t size, gfp_t flags)
{
	return kvmalloc(size, flags | __GFP_ZERO);
}''',
     '''static inline void *kvzalloc(size_t size, gfp_t flags)
{
	return kvmalloc(size, flags | __GFP_ZERO);
}

/* Backport of upstream 4.12 kvmalloc_array() and 4.18 kvcalloc() */
static inline void *kvmalloc_array(size_t n, size_t size, gfp_t flags)
{
	if (size != 0 && n > SIZE_MAX / size)
		return NULL;

	return kvmalloc(n * size, flags);
}

static inline void *kvcalloc(size_t n, size_t size, gfp_t flags)
{
	return kvmalloc_array(n, size, flags | __GFP_ZERO);
}''')

# 4) flow dissector BPF attach/detach declarations (4.4 dissector cannot run them)
edit('include/linux/skbuff.h',
     'static inline u8 skb_metadata_len(const struct sk_buff *skb)',
     '''struct bpf_prog;
union bpf_attr;
int skb_flow_dissector_bpf_prog_attach(const union bpf_attr *attr,
				      struct bpf_prog *prog);
int skb_flow_dissector_bpf_prog_detach(const union bpf_attr *attr);

static inline u8 skb_metadata_len(const struct sk_buff *skb)''')

# 5) ... and their stubs (same behaviour as EurekaV3)
edit('net/core/flow_dissector.c',
     'EXPORT_SYMBOL(skb_flow_dissector_init);',
     '''EXPORT_SYMBOL(skb_flow_dissector_init);

/*
 * BPF_PROG_TYPE_FLOW_DISSECTOR needs the 4.20 dissector; this 4.4 one
 * cannot run it. Programs still load, attaching is refused.
 */
int skb_flow_dissector_bpf_prog_attach(const union bpf_attr *attr,
				      struct bpf_prog *prog)
{
	return -EOPNOTSUPP;
}

int skb_flow_dissector_bpf_prog_detach(const union bpf_attr *attr)
{
	return -ENOENT;
}''')

# 6) bpf_probe_register / unregister / find_raw_tracepoint prototypes
edit('include/linux/trace_events.h',
     '#ifdef CONFIG_BPF_EVENTS\nunsigned int trace_call_bpf(struct trace_event_call *call, void *ctx);',
     'struct bpf_raw_event_map;\n\n#ifdef CONFIG_BPF_EVENTS\nunsigned int trace_call_bpf(struct trace_event_call *call, void *ctx);')
edit('include/linux/trace_events.h',
     'void perf_event_detach_bpf_prog(struct perf_event *event);\n#else',
     '''void perf_event_detach_bpf_prog(struct perf_event *event);
int bpf_probe_register(struct bpf_raw_event_map *btp, struct bpf_prog *prog);
int bpf_probe_unregister(struct bpf_raw_event_map *btp, struct bpf_prog *prog);
struct bpf_raw_event_map *bpf_find_raw_tracepoint(const char *name);
#else''')
edit('include/linux/trace_events.h',
     'static inline void perf_event_detach_bpf_prog(struct perf_event *event) { }',
     '''static inline void perf_event_detach_bpf_prog(struct perf_event *event) { }

static inline int bpf_probe_register(struct bpf_raw_event_map *btp, struct bpf_prog *p)
{
	return -EOPNOTSUPP;
}
static inline int bpf_probe_unregister(struct bpf_raw_event_map *btp, struct bpf_prog *p)
{
	return -EOPNOTSUPP;
}
static inline struct bpf_raw_event_map *bpf_find_raw_tracepoint(const char *name)
{
	return NULL;
}''')

# 7) __close_range (used by the newer fs/open.c)
edit('include/linux/fdtable.h',
     'extern int __close_fd(struct files_struct *files,',
     '''#define CLOSE_RANGE_UNSHARE	(1U << 1)
#define CLOSE_RANGE_CLOEXEC	(1U << 2)

extern int __close_range(unsigned int fd, unsigned int max_fd,
			 unsigned int flags);
extern int __close_fd(struct files_struct *files,''')
edit('fs/file.c',
     'EXPORT_SYMBOL(iterate_fd);',
     '''EXPORT_SYMBOL(iterate_fd);

/**
 * __close_range() - Close all file descriptors in a given range.
 */
int __close_range(unsigned int fd, unsigned int max_fd, unsigned int flags)
{
	unsigned int cur_max;
	struct task_struct *me = current;
	struct files_struct *cur_fds = me->files, *fds = NULL;

	if (flags & ~(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC))
		return -EINVAL;

	if (fd > max_fd)
		return -EINVAL;

	if ((flags & CLOSE_RANGE_UNSHARE) && atomic_read(&cur_fds->count) > 1) {
		int ret = 0;

		fds = dup_fd(cur_fds, &ret);
		if (!fds)
			return ret;
		swap(cur_fds, fds);
	}

	if (flags & CLOSE_RANGE_CLOEXEC) {
		struct fdtable *fdt;

		spin_lock(&cur_fds->file_lock);
		fdt = files_fdtable(cur_fds);
		cur_max = fdt->max_fds - 1;
		max_fd = min(max_fd, cur_max);
		if (fd <= max_fd)
			bitmap_set(fdt->close_on_exec, fd, max_fd - fd + 1);
		spin_unlock(&cur_fds->file_lock);
	} else {
		rcu_read_lock();
		cur_max = files_fdtable(cur_fds)->max_fds - 1;
		rcu_read_unlock();
		max_fd = min(max_fd, cur_max);
		while (fd <= max_fd) {
			__close_fd(cur_fds, fd++);
			cond_resched();
		}
	}

	if (fds) {
		task_lock(me);
		me->files = cur_fds;
		task_unlock(me);
		put_files_struct(fds);
	}

	return 0;
}''')

# 8) vfs_mkobj prototype (implementation comes from EurekaV3 fs/namei.c)
edit('include/linux/fs.h',
     'extern int vfs_whiteout(struct inode *, struct dentry *);',
     '''extern int vfs_whiteout(struct inode *, struct dentry *);

int vfs_mkobj(struct dentry *, umode_t,
		int (*f)(struct dentry *, umode_t, void *),
		void *);''')

# 9) shmem_getattr: old VFS signature (mount/dentry) instead of the newer path-based one
edit('mm/shmem.c',
     '''static int shmem_getattr(const struct path *path, struct kstat *stat,
			 u32 request_mask, unsigned int query_flags)
{
	struct inode *inode = path->dentry->d_inode;''',
     '''static int shmem_getattr(struct vfsmount *mnt, struct dentry *dentry,
			 struct kstat *stat)
{
	struct inode *inode = dentry->d_inode;''')


# 10) vfs_mkobj implementation (needed by kernel/bpf/inode.c)
edit('fs/namei.c',
     'EXPORT_SYMBOL(vfs_create);',
     '''EXPORT_SYMBOL(vfs_create);

int vfs_mkobj(struct dentry *dentry, umode_t mode,
		int (*f)(struct dentry *, umode_t, void *),
		void *arg)
{
	struct inode *dir = dentry->d_parent->d_inode;
	int error = may_create(NULL, dir, dentry);

	if (error)
		return error;
	mode &= S_IALLUGO;
	mode |= S_IFREG;
	error = security_inode_create(dir, dentry, mode);
	if (error)
		return error;
	error = f(dentry, mode, arg);
	if (!error)
		fsnotify_create(dir, dentry);
	return error;
}
EXPORT_SYMBOL(vfs_mkobj);''')

# 11) atomic_cond_read_relaxed fallback (used by kernel/bpf/helpers.c)
edit('include/linux/atomic.h',
     '#define atomic64_cond_read_acquire(v, c)\tsmp_cond_load_acquire(&(v)->counter, (c))',
     r'''#define atomic64_cond_read_acquire(v, c)	smp_cond_load_acquire(&(v)->counter, (c))

#ifndef atomic_cond_read_relaxed
#define atomic_cond_read_relaxed(v, c) ({ \
	typeof((v)->counter) VAL; \
	for (;;) { VAL = READ_ONCE((v)->counter); if (c) break; cpu_relax(); } \
	VAL; })
#endif''')


# 12) XDP netdev ops used by the BPF backport
edit('include/linux/netdevice.h',
     'struct net_device_ops {',
     'struct netdev_bpf;\nstruct xdp_frame;\nstruct bpf_prog;\n\nstruct net_device_ops {')
edit('include/linux/netdevice.h',
     '\tint\t\t\t(*ndo_fill_metadata_dst)(struct net_device *dev,',
     '''\tint\t\t\t(*ndo_bpf)(struct net_device *dev,
\t\t\t\t\t   struct netdev_bpf *bpf);
\tint\t\t\t(*ndo_xdp_xmit)(struct net_device *dev,
\t\t\t\t\t\tstruct xdp_buff *xdp);
\tvoid\t\t\t(*ndo_xdp_flush)(struct net_device *dev);
\tint\t\t\t(*ndo_fill_metadata_dst)(struct net_device *dev,''')


# 13) SDFAT: accept the time_offset mount option used by Android vold
edit('fs/sdfat/sdfat.c',
     '\tOpt_tz_utc,',
     '\tOpt_tz_utc,\n\tOpt_time_offset,')
edit('fs/sdfat/sdfat.c',
     '\t{Opt_tz_utc, "tz=UTC"},',
     '\t{Opt_tz_utc, "tz=UTC"},\n\t{Opt_time_offset, "time_offset=%d"},')
edit('fs/sdfat/sdfat.c',
     '''\t\tcase Opt_tz_utc:
\t\t\topts->tz_utc = 1;
\t\t\tbreak;''',
     '''\t\tcase Opt_tz_utc:
\t\t\topts->tz_utc = 1;
\t\t\tbreak;
\t\tcase Opt_time_offset:
\t\t\tif (match_int(&args[0], &option))
\t\t\t\treturn 0;
\t\t\topts->time_offset = option;
\t\t\tbreak;''')
edit('fs/sdfat/sdfat.h',
     '\tunsigned char tz_utc;',
     '\tunsigned char tz_utc;\n\tint time_offset;')

# 14) netdev_bpf command/struct used by kernel/bpf/offload.c
_block = '''enum bpf_netdev_command {
	XDP_SETUP_PROG,
	XDP_SETUP_PROG_HW,
	XDP_QUERY_PROG,
	BPF_OFFLOAD_VERIFIER_PREP,
	BPF_OFFLOAD_TRANSLATE,
	BPF_OFFLOAD_DESTROY,
	BPF_OFFLOAD_MAP_ALLOC,
	BPF_OFFLOAD_MAP_FREE,
};

struct bpf_prog_offload_ops;
struct bpf_offloaded_map;

struct netdev_bpf {
	enum bpf_netdev_command command;
	union {
		struct {
			u32 flags;
			struct bpf_prog *prog;
		};
		struct {
			u8 prog_attached;
			u32 prog_id;
		};
		struct {
			struct bpf_prog *prog;
			const struct bpf_prog_offload_ops *ops;
		} verifier;
		struct {
			struct bpf_prog *prog;
		} offload;
		struct {
			struct bpf_offloaded_map *offmap;
		};
	};
};

struct net_device_ops {'''
edit('include/linux/netdevice.h', 'struct net_device_ops {', _block)

# 15) ns_get_path_cb: stub for BPF offload netns info
edit('include/linux/proc_ns.h',
     'extern void *ns_get_path(struct path *path, struct task_struct *task,',
     '''typedef struct ns_common *ns_get_path_helper_t(void *);
extern void *ns_get_path_cb(struct path *path, ns_get_path_helper_t ns_get_cb,
			    void *private_data);

extern void *ns_get_path(struct path *path, struct task_struct *task,''')
edit('fs/nsfs.c',
     'int ns_get_name(char *buf, size_t size, struct task_struct *task,',
     '''void *ns_get_path_cb(struct path *path, ns_get_path_helper_t *ns_get_cb,
		     void *private_data)
{
	return ERR_PTR(-EOPNOTSUPP);
}

int ns_get_name(char *buf, size_t size, struct task_struct *task,''')

# 16) sg_init_marker (used by skmsg.h)
edit('include/linux/scatterlist.h',
     'void sg_init_table(struct scatterlist *, unsigned int);',
     '''static inline void sg_init_marker(struct scatterlist *sgl,
				  unsigned int nents)
{
#ifdef CONFIG_DEBUG_SG
	unsigned int i;
	for (i = 0; i < nents; i++)
		sgl[i].sg_magic = SG_MAGIC;
#endif
	sg_mark_end(&sgl[nents - 1]);
}

void sg_init_table(struct scatterlist *, unsigned int);''')

# 17) tcp_bpf_recvmsg prototype (skmsg.h compares against it)
edit('include/linux/skmsg.h',
     'static inline bool sk_has_psock(struct sock *sk)',
     '''int tcp_bpf_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
		    int nonblock, int flags, int *addr_len);

static inline bool sk_has_psock(struct sock *sk)''')

# 18) PFMemallocDrop MIB counter
edit('include/uapi/linux/snmp.h',
     '\t__LINUX_MIB_MAX',
     '\tLINUX_MIB_PFMEMALLOCDROP,\n\t__LINUX_MIB_MAX')

# 19) misc helpers used by the BPF/XDP backport
edit('include/linux/kernel.h',
     '#define ALIGN(x, a)\t\t__ALIGN_KERNEL((x), (a))',
     '#define ALIGN(x, a)\t\t__ALIGN_KERNEL((x), (a))\n#define ALIGN_DOWN(x, a)\t__ALIGN_KERNEL((x) - ((a) - 1), (a))')
edit('include/net/tcp.h',
     '#define TCP_SKB_CB(__skb)\t((struct tcp_skb_cb *)&((__skb)->cb[0]))',
     '''#define TCP_SKB_CB(__skb)\t((struct tcp_skb_cb *)&((__skb)->cb[0]))

static inline void bpf_compute_data_end_sk_skb(struct sk_buff *skb)
{
	TCP_SKB_CB(skb)->bpf.data_end = skb->data + skb_headlen(skb);
}''')
edit('include/linux/if_arp.h',
     '#endif\t/* _LINUX_IF_ARP_H */',
     '''static inline bool dev_is_mac_header_xmit(const struct net_device *dev)
{
	switch (dev->type) {
	case ARPHRD_TUNNEL:
	case ARPHRD_TUNNEL6:
	case ARPHRD_SIT:
	case ARPHRD_IPGRE:
	case ARPHRD_VOID:
	case ARPHRD_NONE:
#ifdef ARPHRD_RAWIP
	case ARPHRD_RAWIP:
#endif
	case ARPHRD_PPP:
		return false;
	default:
		return true;
	}
}

#endif\t/* _LINUX_IF_ARP_H */''')
edit('include/linux/skbuff.h',
     'static inline int skb_mac_header_was_set(const struct sk_buff *skb)',
     '''static inline u32 skb_mac_header_len(const struct sk_buff *skb)
{
	return skb->network_header - skb->mac_header;
}

static inline int skb_mac_header_was_set(const struct sk_buff *skb)''')

# 20) TCP skb cb: BPF fields used by the filter.c backport
edit('include/net/tcp.h',
     '''\t} header;\t/* For incoming frames\t\t*/
#ifdef CONFIG_MPTCP''',
     '''\t} header;\t/* For incoming frames\t\t*/
\t\tstruct {
\t\t\t__u32 flags;
\t\t\tstruct sock *sk_redir;
\t\t\tvoid *data_end;
\t\t} bpf;
#ifdef CONFIG_MPTCP''')


# 21) XDP header for struct xdp_buff
edit('include/linux/netdevice.h',
     '#include <net/dsa.h>',
     '#include <net/dsa.h>\n#include <net/xdp.h>')

# 22) tcp_sock fields exposed by the BPF tcp_sock accessor
_p = f'{root}/include/linux/tcp.h'
_s = open(_p).read()
_start = _s.find('struct tcp_sock {')
_end = _s.find('\n};', _start)
if _start != -1 and _end != -1 and 'data_segs_in' not in _s[_start:_end]:
    _add = '\n\tu32\t\tdata_segs_in;\n\tu32\t\tdata_segs_out;\n\tu32\t\trate_delivered;\n\tu32\t\trate_interval_us;'
    _s = _s[:_end] + _add + _s[_end:]
    open(_p, 'w').write(_s)
    print('[*] include/linux/tcp.h: tcp_sock fields added')

# 23) compiletime_assert: drop the extern-call form. With clang+LTO the dead
#     call to __compiletime_assert_N survives and fails the vmlinux link.
_p = f'{root}/include/linux/compiler.h'
_lines = open(_p).read().split('\n')
for _i, _l in enumerate(_lines):
    if _l.startswith('#define __compiletime_assert(condition, msg, prefix, suffix)'):
        _j = _i
        while '} while (0)' not in _lines[_j]:
            _j += 1
        _lines[_i:_j + 1] = [
            '#define __compiletime_assert(condition, msg, prefix, suffix)\t\t\\',
            '\tdo {\t\t\t\t\t\t\t\\',
            '\t\tbool __cond = !(condition);\t\t\t\t\\',
            '\t\t__compiletime_error_fallback(__cond);\t\t\\',
            '\t} while (0)']
        break
open(_p, 'w').write('\n'.join(_lines))
print('[*] include/linux/compiler.h: compiletime_assert simplified')

# 24) ignore_fs_panic: defined in the base reboot.c, which merge.sh replaces
#     with the KernelSU-Next version; restore definition + set-on-restart.
edit('kernel/reboot.c',
     'int C_A_D = 1;',
     'int C_A_D = 1;\nint ignore_fs_panic = 0; /* suppress fs panic on reboot (Samsung) */')
edit('kernel/reboot.c',
     '''void kernel_restart_prepare(char *cmd)
{
\tblocking_notifier_call_chain(&reboot_notifier_list, SYS_RESTART, cmd);
\tsystem_state = SYSTEM_RESTART;
\tusermodehelper_disable();
\tdevice_shutdown();
}''',
     '''void kernel_restart_prepare(char *cmd)
{
\tblocking_notifier_call_chain(&reboot_notifier_list, SYS_RESTART, cmd);
\tsystem_state = SYSTEM_RESTART;
\tusermodehelper_disable();
\tignore_fs_panic = 1;
\tdevice_shutdown();
}''')

# 25) cgroup_bpf_query wrapper (syscall.c calls it; base cgroup.c only has
#     the attach/detach wrappers)
_detach = '''int cgroup_bpf_detach(struct cgroup *cgrp, struct bpf_prog *prog,
\t\t      enum bpf_attach_type type, u32 flags)
{
\tint ret;

\tmutex_lock(&cgroup_mutex);
\tret = __cgroup_bpf_detach(cgrp, prog, type, flags);
\tmutex_unlock(&cgroup_mutex);
\treturn ret;
}
#endif /* CONFIG_CGROUP_BPF */'''
edit('kernel/cgroup.c',
     _detach,
     _detach.replace('#endif /* CONFIG_CGROUP_BPF */',
     '''int cgroup_bpf_query(struct cgroup *cgrp, const union bpf_attr *attr,
\t\t     union bpf_attr __user *uattr)
{
\tint ret;

\tmutex_lock(&cgroup_mutex);
\tret = __cgroup_bpf_query(cgrp, attr, uattr);
\tmutex_unlock(&cgroup_mutex);
\treturn ret;
}
#endif /* CONFIG_CGROUP_BPF */'''))

# 26) BPF test-run stubs (net/bpf/test_run.c not ported on this base)
_tail = '''\tret = fprog->len;
out:
\trelease_sock(sk);
\treturn ret;
}'''
edit('net/core/filter.c',
     _tail,
     _tail + '''

/* BPF_PROG_TEST_RUN support (net/bpf/test_run.c) is not ported on this base;
 * returning -EOPNOTSUPP keeps the syscall well-defined for userspace.
 */
int bpf_prog_test_run_skb(struct bpf_prog *prog, const union bpf_attr *kattr,
\t\t\t  union bpf_attr __user *uattr)
{
\treturn -EOPNOTSUPP;
}

int bpf_prog_test_run_xdp(struct bpf_prog *prog, const union bpf_attr *kattr,
\t\t\t  union bpf_attr __user *uattr)
{
\treturn -EOPNOTSUPP;
}''')
