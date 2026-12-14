#!/usr/bin/env python3
"""Add skb metadata helpers (needed by the EurekaV3 BPF backport) to a 4.4 tree."""
import sys

root = sys.argv[1].rstrip('/')
p = f'{root}/include/linux/skbuff.h'
s = open(p).read()

if 'skb_metadata_len' not in s:
    # 1) meta_len field in skb_shared_info (same place as EurekaV3)
    anchor = 'struct skb_shared_info {\n\tunsigned char\tnr_frags;'
    assert s.count(anchor) == 1, 'skb_shared_info anchor not unique'
    s = s.replace(anchor, 'struct skb_shared_info {\n\t__u8\t\tmeta_len;\n\tunsigned char\tnr_frags;', 1)

    # 2) helper functions at the end of the header
    block = '''
static inline u8 skb_metadata_len(const struct sk_buff *skb)
{
	return skb_shinfo(skb)->meta_len;
}

static inline void *skb_metadata_end(const struct sk_buff *skb)
{
	return skb_mac_header(skb);
}

static inline bool __skb_metadata_differs(const struct sk_buff *skb_a,
					  const struct sk_buff *skb_b,
					  u8 meta_len)
{
	const void *a = skb_metadata_end(skb_a);
	const void *b = skb_metadata_end(skb_b);
	/* Using more efficient varaiant than plain call to memcmp(). */
#if defined(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS) && BITS_PER_LONG == 64
	u64 diffs = 0;

	switch (meta_len) {
#define CMP_ONE(LEN, MASK)						\\
	case LEN:							\\
		diffs |= ((u64)*((u32 *)a) ^ (u64)*((u32 *)b)) <<	\\
			 (64 - 8 * LEN);					\\
		diffs |= ((u64)*((u16 *)(a + 4)) ^			\\
			  (u64)*((u16 *)(b + 4))) << (64 - 8 * LEN + \\
						      32);		\\
		break;
	CMP_ONE(8, 0xffffffffffffffffULL);
	CMP_ONE(7, 0x00ffffffffffffffULL);
	CMP_ONE(6, 0x0000ffffffffffffULL);
	CMP_ONE(5, 0x000000ffffffffffULL);
	CMP_ONE(4, 0x00000000ffffffffULL);
	CMP_ONE(3, 0x0000000000ffffffULL);
	CMP_ONE(2, 0x000000000000ffffULL);
	CMP_ONE(1, 0x00000000000000ffULL);
	}
	return diffs;
#else
	return memcmp(a, b, meta_len);
#endif
}

static inline bool skb_metadata_differs(const struct sk_buff *skb_a,
					const struct sk_buff *skb_b)
{
	u8 len_a = skb_metadata_len(skb_a);
	u8 len_b = skb_metadata_len(skb_b);

	if (!(len_a | len_b))
		return false;

	return len_a != len_b ?
	       true : __skb_metadata_differs(skb_a, skb_b, len_a);
}

static inline void skb_metadata_set(struct sk_buff *skb, u8 meta_len)
{
	skb_shinfo(skb)->meta_len = meta_len;
}

static inline void skb_metadata_clear(struct sk_buff *skb)
{
	skb_metadata_set(skb, 0);
}
'''
    idx = s.rfind('#endif')
    assert idx != -1
    s = s[:idx] + block + '\n' + s[idx:]
    open(p, 'w').write(s)
    print('[*] skbuff.h: metadata helpers added')
else:
    print('[*] skbuff.h: already present')
