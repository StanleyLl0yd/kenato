"""Bounded normal-return ARM64 CFG for the exact M160 JNI body."""
import hashlib
import struct


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def branch_target(pc, word):
    if word & 0x7c000000 != 0x14000000:
        raise ValueError("Not B/BL")
    return pc + 4 * signed(word & 0x3ffffff, 26)


def cfg(body, base):
    if not body or len(body) % 4 or len(body) > 16384 or base % 4:
        raise ValueError("Invalid bounded AArch64 body")
    graph = {}
    for i, (word,) in enumerate(struct.iter_unpack("<I", body)):
        pc = base + 4 * i
        fall = pc + 4
        if word & 0xfc000000 == 0x14000000:
            successors = (branch_target(pc, word),)
        elif word & 0xff000010 == 0x54000000 or word & 0x7e000000 == 0x34000000:
            successors = (fall, pc + 4 * signed((word >> 5) & 0x7ffff, 19))
        elif word & 0x7e000000 == 0x36000000:
            successors = (fall, pc + 4 * signed((word >> 5) & 0x3fff, 14))
        elif word & 0xfffffc1f == 0xd65f0000 or word & 0xffe0001f == 0xd4200000:
            successors = ()
        elif word & 0xfe000000 == 0xd6000000 and word & 0xfffffc1f != 0xd63f0000:
            raise ValueError("Unsupported indirect control transfer")
        elif word & 0xff000000 == 0xd4000000 or word & 0xff000000 == 0x54000000:
            raise ValueError("Unsupported exception or conditional transfer")
        else:
            # BL/BLR model normal return only. No callee or exception edge claims.
            successors = (fall,)
        if any(not base <= x < base + len(body) or x % 4 for x in successors):
            raise ValueError("Branch exits bounded function")
        graph[pc] = successors
    return graph


def reachable(graph, start, omit=None):
    pending = [start]
    seen = set()
    while pending:
        node = pending.pop()
        if node == omit or node in seen:
            continue
        seen.add(node)
        pending.extend(graph[node])
    return seen


def verify(body, base, constructor_prefix, vtable):
    if base != 0x8e2664 or len(body) != 2348:
        raise ValueError("Unexpected JNI body extent")
    if hashlib.sha256(body).hexdigest() != "11d05a42f19da1774fffed74177f81792645b8025d1035917317d57b6f51b541":
        raise ValueError("Unexpected JNI body identity")
    if hashlib.sha256(constructor_prefix).hexdigest() != "6290cbf1fced8ca8ed19d783eb0b2070840777fbc355e28dd4a9656204e6856d":
        raise ValueError("Constructor prefix mismatch")
    call = 0x8e2910

    def word(pc):
        return struct.unpack_from("<I", body, pc - base)[0]

    if word(call) & 0xfc000000 != 0x94000000 or branch_target(call, word(call)) != 0xa9d04c:
        raise ValueError("Constructor call mismatch")
    # The pinned constructor prefix preserves x0 in x20, then installs x8 at [x20].
    adrp, add, store = struct.unpack_from("<III", constructor_prefix, 0x40)
    if adrp & 0x9f00001f != 0x90000008 or add & 0xffc003ff != 0x91000108 or store != 0xf9000288:
        raise ValueError("Vtable install sequence mismatch")
    page_delta = signed((((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3), 21)
    target = (0xa9d08c & ~0xfff) + (page_delta << 12) + ((add >> 10) & 0xfff)
    if target != vtable:
        raise ValueError("Constructor does not install reviewed vtable")
    # The two reviewed short/long NONE comparisons, plus allocator store and flags.
    for pc, expected in {0x8e289c: 0x52804000, 0x8e2918: 0xf900eff7,
                         0x8e298c: 0xb900cd09, 0x8e29b8: 0x5289e9ca,
                         0x8e29bc: 0x72a8a9ca, 0x8e29c0: 0x6b0a013f,
                         0x8e2aec: 0x5289e9c9, 0x8e2af0: 0x72a8a9c9,
                         0x8e2af4: 0x6b09011f}.items():
        if word(pc) != expected:
            raise ValueError("Reviewed instruction mismatch")
    graph = cfg(body, base)
    all_reachable = reachable(graph, base)
    comparisons = (0x8e29c0, 0x8e2af4)
    required = (0x8e289c, call, 0x8e2918, 0x8e298c)
    if not set(comparisons).issubset(all_reachable):
        raise ValueError("Reviewed comparisons unreachable")
    for pc in required:
        if set(comparisons) & reachable(graph, base, omit=pc):
            raise ValueError("Allocator operation does not dominate both comparisons")
    return {"constructor_call": call, "constructor_target": 0xa9d04c,
            "installed_vtable": target, "none_comparisons": list(comparisons),
            "dominating_allocator_operations": list(required),
            "reachable_instructions": len(all_reachable), "total_instructions": len(graph),
            "normal_return_intraprocedural_dominance": True,
            "callee_exception_or_concurrency_proof": False}
