#!/usr/bin/env python3
"""
Seals, 16KB-page-aligns, signs (v2+v3), and verifies Ty-infinity.apk so that
libtyguard.so enforces exact certificate SHA-256 + full APK Central Directory integrity.
"""
import hashlib
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import zipfile

MARKER = b"TY_SEAL_V1_MARK!"
SEAL_FMT = "<16sII32s32sII"
assert struct.calcsize(SEAL_FMT) == 96


def fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def is_excluded(name: str) -> bool:
    if name.startswith("META-INF/"):
        return True
    if name.startswith("lib/") and name.endswith("/libtyguard.so"):
        return True
    return False


def compute_cd_digest(apk_path: pathlib.Path) -> tuple[int, bytes]:
    entries = []
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if is_excluded(info.filename):
                continue
            entries.append((info.filename.encode("utf-8"), info.file_size, info.CRC & 0xFFFFFFFF))
    entries.sort(key=lambda e: e[0])
    sha = hashlib.sha256()
    for name_b, size, crc in entries:
        sha.update(name_b)
        sha.update(b"\x00")
        sha.update(struct.pack("<QI", size, crc))
        sha.update(b"\n")
    return len(entries), sha.digest()


def build_seal_bytes(cert_sha256: bytes, entry_count: int, cd_digest: bytes) -> bytes:
    assert len(cert_sha256) == 32
    assert len(cd_digest) == 32
    cert_xor = bytes(cert_sha256[i] ^ ((0xA7 + i * 13) & 0xFF) for i in range(32))
    cd_xor = bytes(cd_digest[i] ^ ((0x5C + i * 17) & 0xFF) for i in range(32))
    partial = struct.pack("<16sII32s32sI", MARKER, 1, 1, cert_xor, cd_xor, entry_count)
    checksum = fnv1a_32(partial)
    return partial + struct.pack("<I", checksum)


UNSEALED_STRUCT = struct.pack(SEAL_FMT, MARKER, 1, 0, b"\x00" * 32, b"\x00" * 32, 0, 0)


def patch_so_bytes(so_data: bytes, seal_bytes: bytes, so_name: str) -> bytes:
    idx = so_data.find(UNSEALED_STRUCT)
    if idx < 0:
        raise RuntimeError(f"Unsealed 96-byte TySealBlock not found in {so_name}")
    if so_data.find(UNSEALED_STRUCT, idx + 1) >= 0:
        raise RuntimeError(f"Multiple unsealed TySealBlock structs found in {so_name}")
    return so_data[:idx] + seal_bytes + so_data[idx + len(seal_bytes):]


def load_props(props_path: pathlib.Path) -> dict[str, str]:
    out = {}
    for line in props_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def main() -> None:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <input-apk> <output-apk>", file=sys.stderr)
        sys.exit(2)

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    input_apk = pathlib.Path(sys.argv[1]).resolve()
    output_apk = pathlib.Path(sys.argv[2]).resolve()
    props = load_props(repo_root / "keystore.properties")
    ks_path = (repo_root / props["storeFile"]).resolve()
    ks_pass = props["storePassword"]
    key_alias = props["keyAlias"]
    key_pass = props["keyPassword"]

    sdk_root = pathlib.Path(os.environ.get("ANDROID_HOME", "/opt/android-sdk"))
    zipalign = sdk_root / "build-tools/35.0.0/zipalign"
    apksigner = sdk_root / "build-tools/35.0.0/apksigner"

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        cert_der = tmp / "cert.der"
        subprocess.run(
            [
                "keytool", "-exportcert",
                "-keystore", str(ks_path),
                "-alias", key_alias,
                "-storepass", ks_pass,
                "-file", str(cert_der),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cert_sha256 = hashlib.sha256(cert_der.read_bytes()).digest()

        entry_count, cd_digest = compute_cd_digest(input_apk)
        seal_bytes = build_seal_bytes(cert_sha256, entry_count, cd_digest)

        patched_apk = tmp / "patched.apk"
        tyguard_count = 0
        with zipfile.ZipFile(input_apk, "r") as zin, zipfile.ZipFile(patched_apk, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/"):
                    continue
                data = zin.read(info.filename)
                if info.filename.startswith("lib/") and info.filename.endswith("/libtyguard.so"):
                    data = patch_so_bytes(data, seal_bytes, info.filename)
                    tyguard_count += 1
                zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
                zi.compress_type = info.compress_type
                zi.external_attr = info.external_attr
                zi.create_system = info.create_system
                zi.flag_bits = info.flag_bits & ~0x8  # clear data descriptor flag
                zout.writestr(zi, data)

        if tyguard_count == 0:
            raise RuntimeError("No lib/*/libtyguard.so found in APK")

        aligned_apk = tmp / "aligned.apk"
        subprocess.run(
            [str(zipalign), "-f", "-P", "16", "4", str(patched_apk), str(aligned_apk)],
            check=True,
        )

        output_apk.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["TY_KS_PASS"] = ks_pass
        env["TY_KEY_PASS"] = key_pass
        subprocess.run(
            [
                str(apksigner), "sign",
                "--ks", str(ks_path),
                "--ks-key-alias", key_alias,
                "--ks-pass", "env:TY_KS_PASS",
                "--key-pass", "env:TY_KEY_PASS",
                "--v1-signing-enabled", "false",
                "--v2-signing-enabled", "true",
                "--v3-signing-enabled", "true",
                "--out", str(output_apk),
                str(aligned_apk),
            ],
            check=True,
            env=env,
        )

        subprocess.run(
            [str(apksigner), "verify", "--verbose", "--print-certs", str(output_apk)],
            check=True,
        )

        # Verify CD digest didn't shift after zipalign + signing
        final_count, final_cd = compute_cd_digest(output_apk)
        assert final_count == entry_count, f"Entry count shifted: {entry_count} -> {final_count}"
        assert final_cd == cd_digest, "Central Directory digest shifted after align/sign!"

        print(f"SEALED OK: {output_apk}")
        print(f"  libtyguard.so patched : {tyguard_count} ABI(s)")
        print(f"  covered APK entries   : {entry_count}")
        print(f"  cert SHA-256          : {cert_sha256.hex()}")
        print(f"  CD manifest SHA-256   : {cd_digest.hex()}")


if __name__ == "__main__":
    main()
