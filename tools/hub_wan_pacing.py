"""Write sizing for the paced Hub WAN application meter."""

BLOCK_BYTES = 4096


def write_slice(remaining: int, allowance: int) -> slice:
    """Put a partial block first so the last full block has a full pacing interval.

    Call again with the actual remaining bytes after each nonblocking send.
    A short send therefore leaves the unsent part of that block due next.
    The caller still paces by accepted bytes and enforces its original deadline.
    """
    if type(remaining) is not int or remaining < 0 or type(allowance) is not int or allowance < 0:
        raise ValueError("invalid remaining byte count or pacing allowance")
    # Right-align each block. After a partial send the same calculation
    # picks up at the first unaccepted byte, including in the first block.
    offset = (-remaining) % BLOCK_BYTES
    return slice(offset, min(BLOCK_BYTES, offset + allowance, offset + remaining))
