#!/usr/bin/env python3

"""FS-3AKA reference implementation and primitive microbenchmarks."""

import json
import os
import statistics
import time
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)


def H(*parts: bytes) -> bytes:
    """Hash length-prefixed fields to preserve field boundaries."""
    h = sha256()
    for p in parts:
        h.update(len(p).to_bytes(2, "big"))
        h.update(p)
    return h.digest()


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def mask(data: bytes, *keyparts: bytes) -> bytes:
    """XOR up to 32 bytes with a SHA-256-derived mask."""
    ks = H(b"mask", *keyparts)
    return xor(data, ks[: len(data)])


def scalar_keypair():
    sk = X25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes_raw()


def dh(sk: X25519PrivateKey, pk_bytes: bytes) -> bytes:
    return sk.exchange(X25519PublicKey.from_public_bytes(pk_bytes))


def run_protocol_once(verbose=False):
    """Simulate one honest three-party handshake in process."""
    s = os.urandom(32)

    IDi = os.urandom(16)
    IDj = os.urandom(16)
    ski, PKi = scalar_keypair()
    gi = H(b"gi", IDi, s)
    skj, PKj = scalar_keypair()
    dj = H(b"dj", IDj, s)
    TID = os.urandom(32)

    T1, T2, T3 = os.urandom(4), os.urandom(4), os.urandom(4)

    # M1: user to gateway.
    ska, A = scalar_keypair()
    CID = mask(IDi + IDj, gi, A, T1)
    V1 = H(b"m1", gi, TID, IDi, IDj, A, T1)
    M1 = (TID, A, CID, V1, T1)

    # M2: gateway to sensor.
    gi_g = gi
    assert V1 == H(b"m1", gi_g, TID, IDi, IDj, A, T1), "M1 MAC"
    ids = xor(CID, H(b"mask", gi_g, A, T1)[: len(CID)])
    assert ids == IDi + IDj, "CID open"
    dj_g = dj
    W = mask(IDi, dj_g, T2)
    V2 = H(b"m2", dj_g, IDi, PKi, A, T2)
    M2 = (W, A, PKi, V2, T2)

    # M3: sensor to gateway.
    IDi_r = xor(W, H(b"mask", dj, T2)[: len(W)])
    assert IDi_r == IDi, "W open"
    assert V2 == H(b"m2", dj, IDi, PKi, A, T2), "M2 MAC"
    skc, C = scalar_keypair()
    Keph_ms = dh(skc, A)
    Ksta_ms = dh(skj, PKi)
    SK_ms = H(b"\x01", IDi, IDj, A, C, Keph_ms, Ksta_ms)
    kc_ms = H(b"\x02", IDi, IDj, A, C, Keph_ms, Ksta_ms)
    Vgm = H(b"m3gwn", dj, IDi, C, T3)
    Vsk = H(b"m3u", kc_ms, A, C, T3)
    M3 = (C, Vgm, Vsk, T3)

    # Gateway forwards M3 with the masked pseudonym update.
    assert Vgm == H(b"m3gwn", dj_g, IDi, C, T3), "M3gwn MAC"
    TIDnew = H(b"tidnew", IDi, s, T3)
    NT = mask(TIDnew, gi_g, A, T3)
    Vg = H(b"m3user", gi_g, IDj, C, TIDnew, T3)
    M3p = (C, NT, Vsk, Vg, T3)

    # The user verifies the response and derives the session key.
    TIDnew_u = xor(NT, H(b"mask", gi, A, T3)[: len(NT)])
    assert Vg == H(b"m3user", gi, IDj, C, TIDnew_u, T3), "M3user MAC"
    Keph_u = dh(ska, C)
    Ksta_u = dh(ski, PKj)
    SK_u = H(b"\x01", IDi, IDj, A, C, Keph_u, Ksta_u)
    kc_u = H(b"\x02", IDi, IDj, A, C, Keph_u, Ksta_u)
    assert Vsk == H(b"m3u", kc_u, A, C, T3), "Vsk (key confirmation)"
    Vu = H(b"m4", kc_u, C, A, T3)
    # M4: the gateway relays the user confirmation unchanged.
    assert Vu == H(b"m4", kc_ms, C, A, T3), "M4 confirmation"

    ok = (SK_u == SK_ms)
    if verbose:
        print(f"  Keph match : {Keph_u == Keph_ms}")
        print(f"  Ksta match : {Ksta_u == Ksta_ms}")
        print(f"  kc  match  : {kc_u == kc_ms}  (confirmation key, separate from SK)")
        print(f"  SESSION KEY MATCH: {ok}")
    return ok


def bench(fn, iters, warmup):
    for _ in range(warmup):
        fn()
    s = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        fn()
        s.append(time.perf_counter_ns() - t0)
    s.sort()
    ms = [x / 1e6 for x in s]
    n = len(ms)
    return {"iters": n, "mean_ms": statistics.fmean(ms), "median_ms": ms[n // 2],
            "std_ms": statistics.pstdev(ms), "min_ms": ms[0], "p95_ms": ms[int(0.95 * n)]}


def bench_Tm():
    sk, _ = scalar_keypair()
    _, pk = scalar_keypair()
    return bench(lambda: sk.exchange(X25519PublicKey.from_public_bytes(pk)), 20000, 2000)


def bench_Th():
    msg = os.urandom(160)
    return bench(lambda: sha256(msg).digest(), 200000, 20000)


# Operation counts: scalar multiplications, hashes, and fuzzy-extractor calls.

SCHEMES = {
    "FS-3AKA (this work)":          (6, 23, 1),
    "Shang et al. (Sensors'25)":    (6, 17, 1),
    "Khan et al. (Sci Rep'25)":     (6, 21, 0),
    "Li et al.":                    (6, 19, 1),
    "Huang et al.":                 (12, 48, 1),
}
PER_ENTITY = {
    "FS-3AKA (this work)": {"User": (3, 8, 1), "Gateway": (0, 8, 0), "Sensor": (3, 7, 0)},
    "Shang et al. (Sensors'25)": {"User": (3, 7, 1), "Gateway": (1, 6, 0), "Sensor": (2, 4, 0)},
}


def price(Tm, Th, TB):
    total = {n: nm * Tm + nh * Th + nb * TB for n, (nm, nh, nb) in SCHEMES.items()}
    per_entity = {n: {e: a * Tm + b * Th + c * TB for e, (a, b, c) in ents.items()}
                  for n, ents in PER_ENTITY.items()}
    gw_ours, gw_base = 8 * Th, 1 * Tm + 6 * Th
    scal = {"ours_per_session_ms": gw_ours, "baseline_per_session_ms": gw_base,
            "ours_1000_ms": 1000 * gw_ours, "baseline_1000_ms": 1000 * gw_base,
            "speedup": gw_base / gw_ours}
    return total, per_entity, scal


def main():
    import platform, cryptography
    print("=" * 72)
    print("FS-3AKA reference implementation and benchmark")
    print("=" * 72)
    try:
        for line in open("/proc/cpuinfo"):
            if "model name" in line:
                print("CPU   :", line.split(":", 1)[1].strip()); break
    except Exception:
        pass
    print("Python:", platform.python_version(), "| cryptography:", cryptography.__version__)
    print()

    print("[1] FS-3AKA end-to-end correctness (kc-separated, hash-XOR identity masks)")
    run_protocol_once(verbose=True)
    N = 2000
    ok = sum(run_protocol_once() for _ in range(N))
    print(f"  {ok}/{N} independent runs: all MACs verified and SK_user == SK_sensor")
    assert ok == N, "correctness FAILED"
    print()

    print("[2] primitive micro-benchmarks (single core)")
    Tm, Th = bench_Tm(), bench_Th()
    for label, r in [("T_m (X25519 scalar mult)", Tm), ("T_h (SHA-256, 160B)", Th)]:
        print(f"  {label:30s} mean={r['mean_ms']*1000:8.3f} us  median={r['median_ms']*1000:8.3f} us"
              f"  std={r['std_ms']*1000:7.3f}  (n={r['iters']})")
    print("  T_B (fuzzy extractor) := T_m  [convention of compared literature]")
    print()

    tm, th, tb = Tm["mean_ms"], Th["mean_ms"], Tm["mean_ms"]
    total, per_entity, scal = price(tm, th, tb)
    print("[3] computation cost priced on measured primitives (us)")
    for n, v in sorted(total.items(), key=lambda kv: kv[1]):
        a, b, c = SCHEMES[n]
        cnt = f"{a}Tm+{b}Th" + (f"+{c}TB" if c else "")
        print(f"  {n:30s} {cnt:16s} = {v*1000:8.3f} us")
    print()
    print("  per-entity (us):")
    for n, ents in per_entity.items():
        print(f"    {n:30s} " + "  ".join(f"{e}={c*1000:7.2f}" for e, c in ents.items()))
    print()
    print("[4] gateway scalability (gateway does 0 scalar mult, 8 hashes)")
    print(f"  ours     : 8*Th         = {scal['ours_per_session_ms']*1000:7.3f} us/session"
          f"  -> {scal['ours_1000_ms']:7.3f} ms / 1000 sessions")
    print(f"  baseline : 1*Tm + 6*Th  = {scal['baseline_per_session_ms']*1000:7.3f} us/session"
          f"  -> {scal['baseline_1000_ms']:7.3f} ms / 1000 sessions")
    print(f"  gateway speedup        : {scal['speedup']:.1f}x lighter")
    print()

    out = {"cpu_threads": os.cpu_count(),
           "primitives_ms": {"T_m": Tm, "T_h": Th},
           "primitives_mean_ms": {"T_m": tm, "T_h": th, "T_B": tb},
           "scheme_op_counts": SCHEMES, "total_cost_ms": total,
           "per_entity_ms": per_entity, "gateway_scalability": scal, "correctness_runs": N}
    with open("fs3aka_bench_result.json", "w") as f:
        json.dump(out, f, indent=2)
    print("wrote fs3aka_bench_result.json")


if __name__ == "__main__":
    main()
