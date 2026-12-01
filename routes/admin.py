import json
import os
from flask import Blueprint, make_response, redirect, render_template, request, session
from crypto.operations import decrypt_record
from crypto.operations.data_operations import decrypt_record
from models import db, StrokeRecord
from stroke_model import calculate_level
from utils import merge_sort, search
from crypto import encrypt_data, decrypt_data, decrypt_records
from stroke_model import calc


admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin"):
        return redirect("/admin")

    return render_template("login.html")


@admin_bp.route("/logout")
def admin_logout():
    session.pop("admin", None)
    return redirect("/login")


@admin_bp.route("/", strict_slashes=False)
def admin_dashboard():
    if not session.get("admin"):
        return redirect("/admin/login")

    # ambil parameter search
    q = request.args.get("q", "").strip()

    # ambil semua data
    _records = db.session.query(StrokeRecord).all()
    
    records = decrypt_records(_records)

    if q:
        records = search(records, q, ["name"])

    # SORT
    sort_key = request.args.get("sort", "risk_score")
    order = request.args.get("order", "desc")
    reverse = order == "desc"

    sorted_records = merge_sort(records, sort_key, reverse)

    # kirim ke template
    response = make_response(
        render_template(
            "admin_panel.html",
            data=sorted_records,
            sort_key=sort_key,
            order=order,
        )
    )

    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    return response


from stroke_model import calc

@admin_bp.route("/view/<int:id>")
def admin_view(id):
    if not session.get("admin"):
        return redirect("/login")

    r = db.session.get(StrokeRecord, id)
    if not r:
        return "Record not found", 404

    # 1. Dekripsi data_input langsung dari payload
    data_input = decrypt_data(r.encrypted_payload)

    # 2. Hitung model untuk mendapatkan visual bins dan contrib
    prob, level, bmi, bins, contrib = calc(data_input)

    return render_template(
        "result.html",
        prob=r.risk_score,
        level=level,
        bmi=bmi,
        bins=bins,
        contrib=contrib,
        data=data_input,
    )

@admin_bp.route("/delete/<int:id>")
def admin_delete(id):
    if not session.get("admin"):
        return redirect("/admin/login")

    record = db.session.query(StrokeRecord).get(id)
    if record:
        db.session.delete(record)
        db.session.commit()

    return redirect("/admin")


@admin_bp.route("/benchmark", methods=["GET", "POST"])
def admin_benchmark():
    if not session.get("admin"):
        return redirect("/admin/login")

    from crypto.cipher.aes import AES
    from crypto.cipher.des import DES
    from crypto.cipher.rc4 import RC4
    import statistics
    import time

    default_patient = {
        "name": "Jane Doe",
        "gender": "Female",
        "age": 58.0,
        "hypertension": 1,
        "heart_disease": 0,
        "ever_married": "Yes",
        "work_type": "Private",
        "residence": "Urban",
        "glucose": 154.2,
        "weight": 78.5,
        "height": 162.0,
        "smoking": "formerly smoked",
    }

    preset = request.form.get("preset", "single") if request.method == "POST" else request.args.get("preset", "single")
    try:
        iterations = int(request.form.get("iterations", 500) if request.method == "POST" else request.args.get("iterations", 500))
        iterations = max(50, min(iterations, 3000))
    except (ValueError, TypeError):
        iterations = 500

    if preset == "batch10":
        payload_data = [default_patient] * 10
        payload_str = json.dumps(payload_data, indent=2)
    elif preset == "custom" and request.method == "POST":
        payload_str = request.form.get("custom_payload", "").strip() or json.dumps(default_patient, indent=2)
    else:
        payload_str = json.dumps(default_patient, indent=2)

    from collections import Counter
    import math
    from Crypto.Cipher import AES as AESCipher, DES as DESCipher, ARC4
    from Crypto.Util.Padding import pad

    def calc_entropy(data_bytes):
        if not data_bytes: return 0.0
        total = len(data_bytes)
        counts = Counter(data_bytes)
        return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)

    def calc_avalanche(algo_name, p_bytes):
        mod_bytes = bytes([p_bytes[0] ^ 1]) + p_bytes[1:]
        key16 = b"1234567890123456"
        key8 = b"12345678"
        iv16 = b"\x00" * 16
        iv8 = b"\x00" * 8
        if algo_name == "AES-128":
            c1 = AESCipher.new(key16, AESCipher.MODE_CBC, iv16).encrypt(pad(p_bytes, 16))
            c2 = AESCipher.new(key16, AESCipher.MODE_CBC, iv16).encrypt(pad(mod_bytes, 16))
        elif algo_name == "DES":
            c1 = DESCipher.new(key8, DESCipher.MODE_CBC, iv8).encrypt(pad(p_bytes, 8))
            c2 = DESCipher.new(key8, DESCipher.MODE_CBC, iv8).encrypt(pad(mod_bytes, 8))
        else:
            c1 = ARC4.new(key16).encrypt(p_bytes)
            c2 = ARC4.new(key16).encrypt(mod_bytes)
        flips = sum(bin(x ^ y).count("1") for x, y in zip(c1, c2))
        total_b = len(c1) * 8
        pct = (flips / total_b) * 100.0 if total_b > 0 else 0.0
        return round(pct, 2), calc_entropy(c1)

    payload_bytes = payload_str.encode("utf-8")
    payload_size = len(payload_bytes)

    ciphers = {
        "AES-128": {
            "instance": AES("1234567890123456"),
            "type": "Block (CBC)",
            "key_size": "128-bit (16 B)",
            "security": "High (Standard)",
            "badge_class": "badge-success"
        },
        "DES": {
            "instance": DES("12345678"),
            "type": "Block (CBC)",
            "key_size": "64-bit (56 eff)",
            "security": "Low (Deprecated)",
            "badge_class": "badge-danger"
        },
        "RC4": {
            "instance": RC4("1234567890123456"),
            "type": "Stream Cipher",
            "key_size": "128-bit (Var)",
            "security": "Insecure (Biased)",
            "badge_class": "badge-warning"
        },
    }

    results = []
    for name, meta in ciphers.items():
        cipher = meta["instance"]
        # Warmup
        for _ in range(20):
            _ct = cipher.encrypt(payload_str)
            _ = cipher.decrypt(_ct)

        enc_times = []
        dec_times = []
        sample_ct = ""
        is_valid = True

        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            ct = cipher.encrypt(payload_str)
            t1 = time.perf_counter_ns()
            enc_times.append((t1 - t0) / 1000.0)  # to microseconds (µs)

            sample_ct = ct

            t2 = time.perf_counter_ns()
            pt = cipher.decrypt(ct)
            t3 = time.perf_counter_ns()
            dec_times.append((t3 - t2) / 1000.0)

            if pt != payload_str:
                is_valid = False

        avg_enc_us = statistics.mean(enc_times)
        avg_dec_us = statistics.mean(dec_times)
        ct_bytes = len(sample_ct.encode("utf-8"))
        expansion = ((ct_bytes - payload_size) / payload_size) * 100.0 if payload_size > 0 else 0

        enc_sec = avg_enc_us * 1e-6
        throughput_mbps = (payload_size / enc_sec / (1024 * 1024)) if enc_sec > 0 else 0
        avalanche_pct, entropy_val = calc_avalanche(name, payload_bytes)

        results.append({
            "name": name,
            "type": meta["type"],
            "key_size": meta["key_size"],
            "security": meta["security"],
            "badge_class": meta["badge_class"],
            "enc_us": round(avg_enc_us, 2),
            "dec_us": round(avg_dec_us, 2),
            "ciphertext_bytes": ct_bytes,
            "expansion_pct": round(expansion, 1),
            "throughput_mbps": round(throughput_mbps, 2),
            "avalanche_pct": avalanche_pct,
            "entropy": entropy_val,
            "valid": is_valid,
            "sample_ct": sample_ct[:32] + "..." if len(sample_ct) > 32 else sample_ct,
        })

    # Find fastest
    fastest_enc = min(results, key=lambda r: r["enc_us"])["name"]
    fastest_dec = min(results, key=lambda r: r["dec_us"])["name"]
    smallest_ct = min(results, key=lambda r: r["ciphertext_bytes"])["name"]

    return render_template(
        "admin_benchmark.html",
        results=results,
        payload_size=payload_size,
        payload_str=payload_str,
        iterations=iterations,
        preset=preset,
        fastest_enc=fastest_enc,
        fastest_dec=fastest_dec,
        smallest_ct=smallest_ct,
    )


