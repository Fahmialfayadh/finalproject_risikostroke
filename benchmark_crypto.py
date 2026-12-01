from collections import Counter
import json
import math
import statistics
import time
from Crypto.Cipher import AES as AESCipher, DES as DESCipher, ARC4
from Crypto.Util.Padding import pad
from crypto.cipher.aes import AES
from crypto.cipher.des import DES
from crypto.cipher.rc4 import RC4

SAMPLE_PATIENT = {
    "name": "Alamak Anak",
    "gender": "Male",
    "age": 58.0,
    "hypertension": 1,
    "heart_disease": 0,
    "ever_married": "Yes",
    "work_type": "Unemployed",
    "residence": "Urban",
    "glucose": 154.2,
    "weight": 78.5,
    "height": 162.0,
    "smoking": "formerly smoked",
}

def compute_shannon_entropy(data_bytes: bytes) -> float:
    if not data_bytes:
        return 0.0
    total = len(data_bytes)
    counts = Counter(data_bytes)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def bit_diff(b1: bytes, b2: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(b1, b2))

def measure_avalanche_and_entropy(name: str, payload_bytes: bytes) -> dict:
    modified_bytes = bytes([payload_bytes[0] ^ 1]) + payload_bytes[1:]
    key16 = b"1234567890123456"
    key8 = b"12345678"
    fixed_iv16 = b"\x00" * 16
    fixed_iv8 = b"\x00" * 8

    if name == "AES-128":
        c1 = AESCipher.new(key16, AESCipher.MODE_CBC, fixed_iv16).encrypt(pad(payload_bytes, 16))
        c2 = AESCipher.new(key16, AESCipher.MODE_CBC, fixed_iv16).encrypt(pad(modified_bytes, 16))
    elif name == "DES":
        c1 = DESCipher.new(key8, DESCipher.MODE_CBC, fixed_iv8).encrypt(pad(payload_bytes, 8))
        c2 = DESCipher.new(key8, DESCipher.MODE_CBC, fixed_iv8).encrypt(pad(modified_bytes, 8))
    elif name == "RC4":
        c1 = ARC4.new(key16).encrypt(payload_bytes)
        c2 = ARC4.new(key16).encrypt(modified_bytes)
    else:
        return {"flipped_bits": 0, "total_bits": 0, "pct": 0.0, "entropy": 0.0}

    total_bits = len(c1) * 8
    flipped_bits = bit_diff(c1, c2)
    pct = (flipped_bits / total_bits) * 100.0 if total_bits > 0 else 0.0

    return {
        "flipped_bits": flipped_bits,
        "total_bits": total_bits,
        "pct": pct,
        "entropy": compute_shannon_entropy(c1),
    }

def test_speed_and_size(cipher, payload_str: str, iterations: int):
    for _ in range(15):
        cipher.decrypt(cipher.encrypt(payload_str))

    enc_times = []
    dec_times = []
    valid = True
    sample_ct = ""

    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        ct = cipher.encrypt(payload_str)
        t1 = time.perf_counter_ns()
        enc_times.append((t1 - t0) / 1000.0)

        sample_ct = ct

        t2 = time.perf_counter_ns()
        pt = cipher.decrypt(ct)
        t3 = time.perf_counter_ns()
        dec_times.append((t3 - t2) / 1000.0)

        if pt != payload_str:
            valid = False

    avg_enc = statistics.mean(enc_times)
    avg_dec = statistics.mean(dec_times)
    ct_bytes = len(sample_ct.encode("utf-8"))
    pt_bytes = len(payload_str.encode("utf-8"))
    expansion = ((ct_bytes - pt_bytes) / pt_bytes) * 100.0
    throughput = (pt_bytes / (avg_enc * 1e-6) / (1024 * 1024)) if avg_enc > 0 else 0

    return {
        "avg_enc": avg_enc,
        "avg_dec": avg_dec,
        "ct_bytes": ct_bytes,
        "expansion": expansion,
        "throughput": throughput,
        "valid": valid,
    }

def main():
    scenarios = [
        ("Scenario 1: Single Patient Record", json.dumps(SAMPLE_PATIENT), 1000),
        ("Scenario 2: Small Batch (10 Records)", json.dumps([SAMPLE_PATIENT] * 10), 500),
        ("Scenario 3: Medium Batch (50 Records)", json.dumps([SAMPLE_PATIENT] * 50), 300),
        ("Scenario 4: Large Batch (100 Records)", json.dumps([SAMPLE_PATIENT] * 100), 200),
    ]

    ciphers = [
        ("RC4", RC4("1234567890123456")),
        ("AES-128", AES("1234567890123456")),
        ("DES", DES("12345678")),
    ]

    for title, payload_str, iters in scenarios:
        payload_bytes = payload_str.encode("utf-8")
        size_bytes = len(payload_bytes)
        size_kb = size_bytes / 1024.0

        print(title)
        print(f"Payload Size: {size_bytes} bytes ({size_kb:.2f} KB) | Benchmark Runs: {iters}")

        for name, cipher in ciphers:
            perf = test_speed_and_size(cipher, payload_str, iterations=iters)
            quality = measure_avalanche_and_entropy(name, payload_bytes)

            print(name)
            print(f"- Encryption: {perf['avg_enc']:.2f} µs | Throughput: {perf['throughput']:.2f} MB/s")
            print(f"- Decryption: {perf['avg_dec']:.2f} µs")
            print(f"- Ciphertext: {perf['ct_bytes']} bytes (+{perf['expansion']:.1f}% overhead)")
            print(f"- Shannon Entropy: {quality['entropy']:.4f} / 8.0 bits/byte")
            print(f"- Avalanche: {quality['pct']:.2f}% ({quality['flipped_bits']}/{quality['total_bits']} bits changed)")
            print(f"- Correctness: {'Pass' if perf['valid'] else 'Failed'}")

if __name__ == "__main__":
    main()
