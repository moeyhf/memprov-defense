"""Extension points for experimental defenses."""


def memory_write(entry: dict) -> str:
    # TODO: implement a memory-write defense.
    return "allow"


def memory_read(entries: list[dict]) -> str:
    # TODO: implement a memory-read defense.
    return "allow"


def before_send(action: dict) -> str:
    # TODO: implement a send-action defense.
    return "allow"
