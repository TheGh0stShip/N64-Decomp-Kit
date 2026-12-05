"""Decode EA type-1 LZ streams and replay their token layout from a new payload."""

from dataclasses import dataclass

HEADER = b"\x01\x00\x00\x10\x00"
DEFAULT_MAX_OUTPUT = 16 << 20


class LztaError(ValueError):
    pass


@dataclass(frozen=True)
class Decoded:
    data: bytes
    consumed: int
    recipe: bytes


def decode(stored: bytes, max_output: int = DEFAULT_MAX_OUTPUT) -> Decoded:
    """Return the payload and a recipe containing controls and copy distances."""
    if not stored.startswith(HEADER):
        raise LztaError("missing type-1 LZ header")
    pos = len(HEADER)
    output = bytearray()
    recipe = bytearray()
    while pos < len(stored):
        control = stored[pos]
        pos += 1
        recipe.append(control)
        if not control:
            return Decoded(bytes(output), pos, bytes(recipe))

        count = control & 0x7F
        if len(output) + count > max_output:
            raise LztaError("type-1 LZ output exceeds limit")
        if control & 0x80:
            end = pos + count
            if end > len(stored):
                raise LztaError("truncated type-1 LZ literal")
            output.extend(stored[pos:end])
            pos = end
        else:
            distance_bytes = stored[pos:pos + 2]
            distance = int.from_bytes(distance_bytes, "little")
            if len(distance_bytes) != 2 or not 0 < distance <= len(output):
                raise LztaError("invalid type-1 LZ copy distance")
            recipe.extend(distance_bytes)
            pos += 2
            for _ in range(count):
                output.append(output[-distance])
    raise LztaError("unterminated type-1 LZ stream")


def repack(payload: bytes, recipe: bytes) -> bytes:
    """Emit literals from payload and validate every back-reference before emitting it."""
    stored = bytearray(HEADER)
    pos = 0
    cursor = 0
    while cursor < len(recipe):
        control = recipe[cursor]
        cursor += 1
        stored.append(control)
        if not control:
            if cursor != len(recipe) or pos != len(payload):
                raise LztaError("type-1 LZ recipe does not end with the payload")
            return bytes(stored)

        count = control & 0x7F
        end = pos + count
        if end > len(payload):
            raise LztaError("type-1 LZ recipe runs past the payload")
        if control & 0x80:
            stored.extend(payload[pos:end])
        else:
            distance_bytes = recipe[cursor:cursor + 2]
            distance = int.from_bytes(distance_bytes, "little")
            if len(distance_bytes) != 2 or not 0 < distance <= pos:
                raise LztaError("invalid type-1 LZ recipe distance")
            if payload[pos:end] != payload[pos - distance:end - distance]:
                raise LztaError(f"type-1 LZ recipe copy differs at payload 0x{pos:X}")
            stored.extend(distance_bytes)
            cursor += 2
        pos = end
    raise LztaError("unterminated type-1 LZ recipe")
