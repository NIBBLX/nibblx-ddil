#!/usr/bin/env python3
"""Generate a zero-dependency CycloneDX 1.5 SBOM for nibblx-ddil."""
import hashlib
import json
import os
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "1.4.2"
COMPONENTS = {
    "core-fec": "Zero-dep C++20 GF(256) Systematic Cauchy + Rateless RLNC + In-Network Recoding FEC Engine",
    "core-crdt": "Zero-dep C++20 HLC Delta-State CRDT + 16-Bucket SHA3-256 Merkle Engine",
    "core-wire": "Zero-dep C++20 FIPS-203 ML-KEM-1024 + Session KDF + NIBBLX-512 SIV + Anti-Replay Wire Engine",
    "ddild": "Zero-dep std-only Rust DDIL Mesh Daemon (PRoPHETv2 RFC 6693 + Binary Spray-and-Focus, Live ML-KEM-1024 Handshake, Linux Serial KISS LoRa Adapter, Store-Carry-Forward)",
}

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def collect_files(sub):
    base = os.path.join(ROOT, sub)
    out = []
    for dp, dns, fns in os.walk(base):
        dns[:] = sorted(d for d in dns if d not in {"build", "target", "__pycache__"})
        for fn in sorted(fns):
            if fn.endswith((".h", ".hpp", ".cpp", ".rs", ".toml", "Makefile")):
                out.append(os.path.join(dp, fn))
    return out

components = []
total_files = 0
for name, desc in COMPONENTS.items():
    files = collect_files(name)
    total_files += len(files)
    agg = hashlib.sha256()
    for f in files:
        agg.update(sha256_file(f).encode("ascii"))
    components.append({
        "type": "library" if name.startswith("core-") else "application",
        "bom-ref": f"nibblx:{name}@{VERSION}",
        "name": name,
        "version": VERSION,
        "supplier": {"name": "NIBBLX (India)"},
        "licenses": [{"license": {"id": "LicenseRef-NIBBLX-Evaluation-1.0"}}],
        "description": desc,
        "hashes": [{"alg": "SHA-256", "content": agg.hexdigest()}],
        "properties": [
            {"name": "nibblx:external_dependencies", "value": "0"},
            {"name": "nibblx:source_files_count", "value": str(len(files))},
        ],
    })

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": {
            "type": "application",
            "name": "nibblx-ddil",
            "version": VERSION,
            "licenses": [{"license": {"id": "LicenseRef-NIBBLX-Evaluation-1.0"}}],
        },
    },
    "components": components,
    "dependencies": [],
    "properties": [{"name": "nibblx:audited_source_files", "value": str(total_files)}],
}

out_path = os.path.join(ROOT, "docs", "sbom-cyclonedx.json")
os.makedirs(os.path.dirname(out_path), exist_ok=True)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(sbom, f, indent=2)
print(f"[SBOM] Generated CycloneDX 1.5 SBOM v{VERSION} -> {out_path} ({len(components)} internal components, 0 third-party deps, {total_files} files hashed)")
