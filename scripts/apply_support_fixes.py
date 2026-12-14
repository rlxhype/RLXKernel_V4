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

# 1) ftruncate prototypes (off_t instead of unsigned long)
edit('include/linux/syscalls.h',
     'asmlinkage long sys_ftruncate(unsigned int fd, unsigned long length);',
     'asmlinkage long sys_ftruncate(unsigned int fd, off_t length);')
edit('include/linux/compat.h',
     'asmlinkage long compat_sys_ftruncate(unsigned int, compat_ulong_t);',
     'asmlinkage long compat_sys_ftruncate(unsigned int, compat_off_t);')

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
