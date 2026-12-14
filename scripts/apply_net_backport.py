#!/usr/bin/env python3
"""Networking API backports needed by the EurekaV3 BPF/XDP code on R15."""
import sys

root = sys.argv[1].rstrip('/')

def edit(path, old, new):
    p = f'{root}/{path}'
    s = open(p).read()
    if new in s:
        return
    assert old in s, f'anchor not found in {path}: {old[:70]!r}'
    open(p, 'w').write(s.replace(old, new, 1))
    print(f'[*] {path}: patched')

# 1) TUNNEL_NOCACHE flag
edit('include/net/ip_tunnels.h',
     '#define TUNNEL_KEY\t\t__cpu_to_be16(0x04)',
     '#define TUNNEL_KEY\t\t__cpu_to_be16(0x04)\n#define TUNNEL_NOCACHE\t\t__cpu_to_be16(0x2000)')

# 2) sock flags offset + NO_QUEUE_MAPPING
edit('include/net/sock.h',
     '#define sk_tx_queue_mapping\t__sk_common.skc_tx_queue_mapping',
     '#define sk_tx_queue_mapping\t__sk_common.skc_tx_queue_mapping\n#define NO_QUEUE_MAPPING\tUSHRT_MAX')
edit('include/net/sock.h',
     '''\tkmemcheck_bitfield_begin(flags);
\tunsigned int\t\tsk_shutdown  : 2,''',
     '''\tunsigned int\t\t__sk_flags_offset[0];
#ifdef __BIG_ENDIAN_BITFIELD
#define SK_FL_PROTO_SHIFT  16
#define SK_FL_PROTO_MASK   0x00ff0000

#define SK_FL_TYPE_SHIFT   0
#define SK_FL_TYPE_MASK    0x0000ffff
#else
#define SK_FL_PROTO_SHIFT  8
#define SK_FL_PROTO_MASK   0x0000ff00

#define SK_FL_TYPE_SHIFT   16
#define SK_FL_TYPE_MASK    0xffff0000
#endif

\tkmemcheck_bitfield_begin(flags);
\tunsigned int\t\tsk_shutdown  : 2,''')

# 3) qdisc_skb_cb: flow_keys pointer shares storage with the basic fields
edit('include/net/sch_generic.h',
     '''struct qdisc_skb_cb {
\tunsigned int\t\tpkt_len;
\tu16\t\t\tslave_dev_queue_mapping;
\tu16\t\t\ttc_classid;
#define QDISC_CB_PRIV_LEN 20
\tunsigned char\t\tdata[QDISC_CB_PRIV_LEN];
};''',
     '''struct bpf_flow_keys;

struct qdisc_skb_cb {
\tunion {
\t\tstruct {
\t\t\tunsigned int\tpkt_len;
\t\t\tu16\t\tslave_dev_queue_mapping;
\t\t\tu16\t\ttc_classid;
\t\t};
\t\tstruct bpf_flow_keys *flow_keys;
\t};
#define QDISC_CB_PRIV_LEN 20
\tunsigned char\t\tdata[QDISC_CB_PRIV_LEN];
};''')

# 4) ipv6 BPF stub (bind6 is not available on this base -> EOPNOTSUPP)
edit('include/net/addrconf.h',
     'extern const struct ipv6_stub *ipv6_stub __read_mostly;',
     '''extern const struct ipv6_stub *ipv6_stub __read_mostly;

/* A stub used by bpf helpers. */
struct ipv6_bpf_stub {
\tint (*inet6_bind)(struct sock *sk, struct sockaddr *uaddr, int addr_len,
\t\t\t  bool force_bind_address_no_port, bool with_lock);
};
extern const struct ipv6_bpf_stub *ipv6_bpf_stub __read_mostly;''')
edit('net/ipv6/af_inet6.c',
     'static int __init inet6_init(void)',
     '''static int rlx_inet6_bind(struct sock *sk, struct sockaddr *uaddr, int addr_len,
\t\t\t bool force_bind_address_no_port, bool with_lock)
{
\treturn -EOPNOTSUPP;
}

static const struct ipv6_bpf_stub ipv6_bpf_stub_impl = {
\t.inet6_bind = rlx_inet6_bind,
};

static int __init inet6_init(void)''')
edit('net/ipv6/af_inet6.c',
     '\tipv6_stub = &ipv6_stub_impl;',
     '\tipv6_stub = &ipv6_stub_impl;\n\tipv6_bpf_stub = &ipv6_bpf_stub_impl;')

# 5) __inet_bind wrapper (BPF bind4 helper)
edit('include/net/inet_common.h',
     'int inet_bind(struct socket *sock, struct sockaddr *uaddr, int addr_len);',
     '''int inet_bind(struct socket *sock, struct sockaddr *uaddr, int addr_len);
int __inet_bind(struct sock *sk, struct sockaddr *uaddr, int addr_len,
\t\tbool force_bind_address_no_port, bool with_lock);''')
edit('net/ipv4/af_inet.c',
     'int inet_bind(struct socket *sock, struct sockaddr *uaddr, int addr_len)',
     '''int __inet_bind(struct sock *sk, struct sockaddr *uaddr, int addr_len,
\t\tbool force_bind_address_no_port, bool with_lock)
{
\tstruct socket *sock = sk->sk_socket;

\tif (!sock)
\t\treturn -EINVAL;
\treturn inet_bind(sock, uaddr, addr_len);
}

int inet_bind(struct socket *sock, struct sockaddr *uaddr, int addr_len)''')

# 6) hlist_is_singular_node + sk_bpf_storage (BPF sk storage)
edit('include/linux/list.h',
     'static inline void hlist_move_list(struct hlist_head *old,',
     '''static inline int
hlist_is_singular_node(struct hlist_node *n, struct hlist_head *h)
{
\treturn !n->next && n->pprev == &h->first;
}

static inline void hlist_move_list(struct hlist_head *old,''')
edit('include/net/sock.h',
     'void                    (*sk_destruct)(struct sock *sk);',
     '''void                    (*sk_destruct)(struct sock *sk);
#ifdef CONFIG_BPF_SYSCALL
\tstruct bpf_sk_storage __rcu\t*sk_bpf_storage;
#endif''')

# 7) TCA_BPF_FLAGS_GEN / TCA_BPF_TAG (cls_bpf dump path)
edit('include/uapi/linux/pkt_cls.h',
     '\tTCA_BPF_FLAGS,\n\t__TCA_BPF_MAX,',
     '\tTCA_BPF_FLAGS,\n\tTCA_BPF_FLAGS_GEN,\n\tTCA_BPF_TAG,\n\t__TCA_BPF_MAX,')
