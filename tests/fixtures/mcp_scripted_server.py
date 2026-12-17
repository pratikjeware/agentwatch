"""A stdio peer that answers each request with canned lines (tests only).

``SCRIPT`` holds a JSON list with one entry per request: a list of lines to
write back, where ``{id}`` becomes the request's id, ``{request}`` the
whole request, and a line ``@big:N`` becomes N ``x`` characters. Once the script is used
up the server exits, unless ``HANG`` is set, in which case it ignores its
input closing and waits (to test the client's kill path). It reads stdin and
writes stdout only, so it is safe to run on the host.
"""

import json
import os
import sys
import time


def main() -> None:
    script = json.loads(os.environ["SCRIPT"])
    for answers in script:
        line = sys.stdin.readline()
        if not line:
            break
        request = line.strip()
        request_id = json.loads(request)["id"]
        for template in answers:
            if template.startswith("@big:"):
                answer = "x" * int(template.removeprefix("@big:"))
            else:
                answer = template.replace("{id}", str(request_id)).replace("{request}", request)
            sys.stdout.write(answer + "\n")
        sys.stdout.flush()
    if os.environ.get("HANG"):
        time.sleep(60)


if __name__ == "__main__":
    main()
