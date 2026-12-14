import base64
import hashlib
import os
from pathlib import Path
from typing import BinaryIO, Iterator

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import HTTPException

from app.config import RECORDING_ENCRYPTION_KEY, SECRET_KEY

MAGIC_HEADER = b"DVHUBENC"
NONCE_SIZE = 16
HEADER_SIZE = len(MAGIC_HEADER) + NONCE_SIZE


def _aes_key() -> bytes:
    raw = RECORDING_ENCRYPTION_KEY.strip()
    if raw:
        try:
            decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            if len(decoded) >= 32:
                return decoded[:32]
        except Exception:
            pass
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return hashlib.sha256(SECRET_KEY.encode("utf-8")).digest()


def encrypt_stream_to_file(src: BinaryIO, dest: Path, max_size: int) -> int:
    """Encrypts incoming file stream using AES-256-CTR with a random 16-byte nonce.

    Returns plaintext byte length.
    """
    nonce = os.urandom(NONCE_SIZE)
    cipher = Cipher(algorithms.AES(_aes_key()), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    total_plain = 0

    try:
        with open(dest, "wb") as out:
            out.write(MAGIC_HEADER)
            out.write(nonce)
            while chunk := src.read(1 << 20):
                total_plain += len(chunk)
                if total_plain > max_size:
                    raise HTTPException(
                        status_code=413,
                        detail="Recording exceeds 100 MB limit",
                    )
                out.write(encryptor.update(chunk))
            final_bytes = encryptor.finalize()
            if final_bytes:
                out.write(final_bytes)
    except HTTPException:
        dest.unlink(missing_ok=True)
        raise

    return total_plain


def plaintext_size(path: Path) -> int:
    raw_size = path.stat().st_size
    if raw_size >= HEADER_SIZE:
        with open(path, "rb") as f:
            if f.read(len(MAGIC_HEADER)) == MAGIC_HEADER:
                return raw_size - HEADER_SIZE
    return raw_size


def iter_decrypted_range(
    path: Path,
    start: int,
    end: int,
    chunk_size: int = 64 * 1024,
) -> Iterator[bytes]:
    """Streams plaintext bytes [start..end] inclusive, supporting O(1) HTTP Range seeks."""
    with open(path, "rb") as f:
        header = f.read(HEADER_SIZE)
        if len(header) == HEADER_SIZE and header[: len(MAGIC_HEADER)] == MAGIC_HEADER:
            nonce = header[len(MAGIC_HEADER) :]
            block_index = start // 16
            block_offset = start % 16

            # AES-CTR increments the 128-bit big-endian counter per 16-byte block.
            counter_int = (int.from_bytes(nonce, "big") + block_index) % (1 << 128)
            seek_nonce = counter_int.to_bytes(16, "big")
            cipher = Cipher(algorithms.AES(_aes_key()), modes.CTR(seek_nonce))
            decryptor = cipher.decryptor()

            f.seek(HEADER_SIZE + block_index * 16)
            to_read = (end - start + 1) + block_offset
            skip = block_offset
            while to_read > 0:
                data = f.read(min(chunk_size, to_read))
                if not data:
                    break
                to_read -= len(data)
                plain = decryptor.update(data)
                if skip > 0:
                    plain = plain[skip:]
                    skip = 0
                if plain:
                    yield plain
            tail = decryptor.finalize()
            if tail:
                if skip > 0:
                    tail = tail[skip:]
                if tail:
                    yield tail
        else:
            f.seek(start)
            remaining = end - start + 1
            while remaining > 0:
                data = f.read(min(chunk_size, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data
