import random, zlib, os
r = random.Random(11)
def text(n, seed):
    rr = random.Random(seed)
    words = [bytes(rr.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(rr.randrange(2, 9))) for _ in range(200)]
    return b" ".join(rr.choice(words) for _ in range(n))[:n]
ins = {
 "one": b"A",
 "two": b"AB",
 "runs": b"\0" * 5000 + b"xyz" * 800 + b"\xff" * 300,
 "text": text(40000, 3),
 "bin": bytes(r.randrange(256) for _ in range(3000)) * 2,
 "far": bytes(r.randrange(256) for _ in range(40000)) + bytes(range(256)) * 3,   # offsets >= 32000
 "mid": b"".join(bytes(r.randrange(256) for _ in range(20)) + b"0123456789abcdef" for _ in range(300)),
 "rep": (b"abcdefgh" + bytes(r.randrange(256) for _ in range(5))) * 400,
 "rand": bytes(r.randrange(256) for _ in range(5000)),
}
for k, v in ins.items():
    open(f"in_{k}.bin", "wb").write(v)
