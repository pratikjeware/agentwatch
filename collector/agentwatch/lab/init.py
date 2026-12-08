"""Create the lab's secrets: passwords, TLS certificates and the user file.

``agentwatch lab init`` runs this once, before the first ``docker compose
up``. Everything it writes is local to the checkout and git-ignored
(ADR 0014):

* ``lab/.env`` (``0600``): three random passwords, for the ``admin`` user,
  the Dashboards server user ``kibanaserver`` and the ingest user
  ``agentwatch_writer``. Docker Compose and :class:`LabSettings` read it.
* ``lab/.state/certs/``: a lab CA and one node certificate for
  ``opensearch``, ``localhost`` and ``127.0.0.1``, made with the ``openssl``
  command line (OpenSSL or LibreSSL). The CA key never leaves this directory.
* ``lab/.state/security/internal_users.yml``: the security plugin's users,
  with bcrypt hashes made by the plugin's own ``hash.sh`` inside the pinned
  OpenSearch image, so no password hashing library is needed here.
* ``lab/.state/secrets/vector/agentwatch_writer_password`` (``0600``): the
  ingest password for Vector's ``directory`` secret backend (Vector 0.57 and
  later no longer interpolate environment variables by default).

Each step only creates what is missing, so ``init`` is safe to re-run. The
one inconsistent state, a user file without the ``.env`` it was made from,
is refused with a pointer to ``make lab-reset``.
"""

import os
import secrets
import stat
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml

PASSWORD_VARIABLES = (
    "OPENSEARCH_ADMIN_PASSWORD",
    "OPENSEARCH_KIBANASERVER_PASSWORD",
    "AGENTWATCH_WRITER_PASSWORD",
)
"""``lab/.env`` variables, in file order."""

USERS = {
    "admin": "OPENSEARCH_ADMIN_PASSWORD",
    "kibanaserver": "OPENSEARCH_KIBANASERVER_PASSWORD",
    "agentwatch_writer": "AGENTWATCH_WRITER_PASSWORD",
}
"""Internal users and the ``.env`` variable holding each password."""

_USER_DESCRIPTIONS = {
    "admin": "Lab administrator (all_access): setup and Dashboards login",
    "kibanaserver": "OpenSearch Dashboards server",
    "agentwatch_writer": "Vector and agentwatch lab replay: write events only",
}

_RESERVED_USERS = frozenset({"admin", "kibanaserver"})

HASH_TOOL = "/usr/share/opensearch/plugins/opensearch-security/tools/hash.sh"
"""bcrypt helper shipped in the OpenSearch image."""

CA_SUBJECT = "/O=AgentWatch/OU=lab/CN=AgentWatch lab CA"
"""Lab CA certificate subject."""

NODE_DN_SUBJECT = "/O=AgentWatch/OU=lab/CN=opensearch"
"""Node certificate subject; ``opensearch.yml`` lists it as ``nodes_dn``."""

CA_DAYS = 3650
NODE_DAYS = 825
"""Certificate lifetimes in days (825 is the longest that macOS trusts for a leaf)."""

_OPENSSL_CONFIG = """\
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[v3_node]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
subjectAltName = DNS:opensearch, DNS:localhost, IP:127.0.0.1
"""


class LabInitError(Exception):
    """Raised when the lab's secrets cannot be created or are inconsistent."""


class CommandRunner(Protocol):
    """Runs one external command and returns its standard output."""

    def __call__(self, args: Sequence[str], env: Mapping[str, str] | None = None) -> str:
        """Run ``args`` (no shell) with extra environment ``env``."""
        ...


def run_command(args: Sequence[str], env: Mapping[str, str] | None = None) -> str:
    """Run a command without a shell; fail with its stderr on a non-zero exit.

    Args:
        args: Program and arguments.
        env: Variables added to the current environment (used to pass a
            password to ``docker run -e NAME`` without putting it on a
            command line).

    Returns:
        The command's standard output.

    Raises:
        LabInitError: If the program is missing or exits non-zero.
    """
    full_env = {**os.environ, **(env or {})}
    try:
        # Fixed openssl/docker argument lists, never a shell (issue #40).
        done = subprocess.run(  # noqa: S603
            list(args), env=full_env, capture_output=True, text=True, check=False, timeout=600
        )
    except FileNotFoundError as exc:
        msg = f"{args[0]}: command not found; see docs/installation.md"
        raise LabInitError(msg) from exc
    except subprocess.TimeoutExpired as exc:
        msg = f"{args[0]}: timed out after {exc.timeout} s"
        raise LabInitError(msg) from exc
    if done.returncode != 0:
        msg = f"{args[0]} exited {done.returncode}: {done.stderr.strip()[-2000:]}"
        raise LabInitError(msg)
    return done.stdout


@dataclass(frozen=True)
class LabPaths:
    """Where ``init`` writes, relative to the lab directory.

    Attributes:
        lab_dir: The ``lab/`` directory of the checkout.
    """

    lab_dir: Path

    @property
    def env_file(self) -> Path:
        """``lab/.env``: the generated passwords."""
        return self.lab_dir / ".env"

    @property
    def state_dir(self) -> Path:
        """``lab/.state``: certificates, user file, Vector checkpoints."""
        return self.lab_dir / ".state"

    @property
    def certs_dir(self) -> Path:
        """``lab/.state/certs``."""
        return self.state_dir / "certs"

    @property
    def ca_cert(self) -> Path:
        """The lab CA certificate that every client verifies against."""
        return self.certs_dir / "root-ca.pem"

    @property
    def users_file(self) -> Path:
        """``lab/.state/security/internal_users.yml``."""
        return self.state_dir / "security" / "internal_users.yml"

    @property
    def vector_secret(self) -> Path:
        """The writer password file Vector reads with its directory secret backend."""
        return self.state_dir / "secrets" / "vector" / "agentwatch_writer_password"

    @property
    def vector_dir(self) -> Path:
        """``lab/.state/vector``: Vector's checkpoint directory."""
        return self.state_dir / "vector"


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(stat.S_IRWXU)


def parse_env_file(text: str) -> dict[str, str]:
    """Parse ``KEY=value`` lines, ignoring blanks and ``#`` comments.

    Args:
        text: Contents of ``lab/.env``.

    Returns:
        The variables.

    Raises:
        LabInitError: If a non-comment line has no ``=``.
    """
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            msg = f"lab/.env line {number}: expected KEY=value"
            raise LabInitError(msg)
        values[key.strip()] = value.strip()
    return values


def render_env_file(passwords: Mapping[str, str]) -> str:
    """Render ``lab/.env`` with a header explaining what it is.

    Args:
        passwords: One value per name in :data:`PASSWORD_VARIABLES`.

    Returns:
        The file contents.
    """
    lines = [
        "# AgentWatch lab passwords, generated by `agentwatch lab init`.",
        "# Local to this checkout and git-ignored. Changing a value after the first",
        "# `make lab-up` needs `make lab-reset` (the users are stored in OpenSearch).",
    ]
    lines += [f"{name}={passwords[name]}" for name in PASSWORD_VARIABLES]
    return "\n".join(lines) + "\n"


def ensure_env_file(paths: LabPaths) -> dict[str, str]:
    """Create ``lab/.env`` with random passwords unless it exists.

    Args:
        paths: Lab layout.

    Returns:
        The password variables from the (new or existing) file.

    Raises:
        LabInitError: If an existing file lacks a password, or if the user
            file exists without ``.env`` (passwords would no longer match).
    """
    if not paths.env_file.exists():
        if paths.users_file.exists():
            msg = (
                f"{paths.users_file} exists but {paths.env_file} does not, so the "
                "passwords are lost; run `make lab-reset` to start the lab afresh"
            )
            raise LabInitError(msg)
        generated = {name: secrets.token_urlsafe(24) for name in PASSWORD_VARIABLES}
        paths.lab_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(paths.env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_env_file(generated))
    values = parse_env_file(paths.env_file.read_text(encoding="utf-8"))
    missing = [name for name in PASSWORD_VARIABLES if not values.get(name)]
    if missing:
        msg = f"{paths.env_file}: missing {', '.join(missing)}; delete it and re-run init"
        raise LabInitError(msg)
    return {name: values[name] for name in PASSWORD_VARIABLES}


def ensure_certificates(paths: LabPaths, run: CommandRunner = run_command) -> bool:
    """Create the lab CA and node certificate unless ``root-ca.pem`` exists.

    Args:
        paths: Lab layout.
        run: Command runner (injected for tests).

    Returns:
        True if certificates were created.

    Raises:
        LabInitError: If ``openssl`` is missing or fails.
    """
    if paths.ca_cert.exists():
        return False
    certs = paths.certs_dir
    _private_dir(certs)
    config = certs / "openssl.cnf"
    config.write_text(_OPENSSL_CONFIG, encoding="utf-8")
    ca_key, node_tmp = certs / "root-ca-key.pem", certs / "node-tmp.pem"
    node_key = certs / "node-key.pem"
    steps: list[list[str]] = [
        ["openssl", "genrsa", "-out", str(ca_key), "3072"],
        ["openssl", "req", "-new", "-x509", "-sha256", "-config", str(config),
         "-extensions", "v3_ca", "-key", str(ca_key), "-subj", CA_SUBJECT,
         "-days", str(CA_DAYS), "-out", str(paths.ca_cert)],
        ["openssl", "genrsa", "-out", str(node_tmp), "3072"],
        # The security plugin needs the node key in PKCS#8 form.
        ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(node_tmp), "-out", str(node_key)],
        ["openssl", "req", "-new", "-config", str(config), "-key", str(node_key),
         "-subj", NODE_DN_SUBJECT, "-out", str(certs / "node.csr")],
        ["openssl", "x509", "-req", "-sha256", "-in", str(certs / "node.csr"),
         "-CA", str(paths.ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
         "-extfile", str(config), "-extensions", "v3_node",
         "-days", str(NODE_DAYS), "-out", str(certs / "node.pem")],
    ]  # fmt: skip
    for step in steps:
        run(step)
    for leftover in (node_tmp, certs / "node.csr", certs / "root-ca.srl"):
        leftover.unlink(missing_ok=True)
    ca_key.chmod(0o600)
    # Mounted read-only into containers that run as other users (OpenSearch
    # is uid 1000), so these must be world-readable; the 0700 directory keeps
    # other local users out.
    for mounted in (paths.ca_cert, certs / "node.pem", node_key):
        mounted.chmod(0o644)
    return True


def parse_hash_output(output: str) -> str:
    """Pick the bcrypt hash out of ``hash.sh`` output (it may print warnings first).

    Args:
        output: Standard output of ``hash.sh``.

    Returns:
        The last line that looks like a bcrypt hash.

    Raises:
        LabInitError: If there is none.
    """
    hashes = [line.strip() for line in output.splitlines() if line.strip().startswith("$2")]
    if not hashes:
        msg = "hash.sh printed no bcrypt hash"
        raise LabInitError(msg)
    return hashes[-1]


def hash_password(image: str, password: str, run: CommandRunner = run_command) -> str:
    """Hash a password with the security plugin's ``hash.sh`` in ``image``.

    The password reaches the container through ``-e AW_PASSWORD`` with the
    value in the environment of ``docker`` itself, so it is never on a
    command line.

    Args:
        image: Pinned OpenSearch image reference.
        password: Clear-text password.
        run: Command runner (injected for tests).

    Returns:
        A bcrypt hash.

    Raises:
        LabInitError: If Docker is missing or the tool fails.
    """
    output = run(
        ["docker", "run", "--rm", "--network", "none", "-e", "AW_PASSWORD",
         "--entrypoint", HASH_TOOL, image, "-env", "AW_PASSWORD"],
        {"AW_PASSWORD": password},
    )  # fmt: skip
    return parse_hash_output(output)


def render_internal_users(hashes: Mapping[str, str]) -> str:
    """Render ``internal_users.yml`` for the security plugin.

    Args:
        hashes: bcrypt hash per user name in :data:`USERS`.

    Returns:
        YAML text.
    """
    document: dict[str, object] = {"_meta": {"type": "internalusers", "config_version": 2}}
    for user in USERS:
        document[user] = {
            "hash": hashes[user],
            "reserved": user in _RESERVED_USERS,
            "description": _USER_DESCRIPTIONS[user],
        }
    header = "---\n# Generated by `agentwatch lab init` from lab/.env. Do not edit.\n"
    return header + yaml.safe_dump(document, sort_keys=False)


def ensure_users_file(
    paths: LabPaths, passwords: Mapping[str, str], image: str, run: CommandRunner = run_command
) -> bool:
    """Create ``internal_users.yml`` unless it exists.

    Args:
        paths: Lab layout.
        passwords: From :func:`ensure_env_file`.
        image: OpenSearch image used to run ``hash.sh``.
        run: Command runner (injected for tests).

    Returns:
        True if the file was created.

    Raises:
        LabInitError: If hashing fails.
    """
    if paths.users_file.exists():
        return False
    hashes = {user: hash_password(image, passwords[var], run) for user, var in USERS.items()}
    _private_dir(paths.users_file.parent)
    paths.users_file.write_text(render_internal_users(hashes), encoding="utf-8")
    paths.users_file.chmod(0o644)  # read by uid 1000 in the container; see certificates
    return True


def ensure_vector_secret(paths: LabPaths, passwords: Mapping[str, str]) -> bool:
    """Write the writer password for Vector's secret backend unless it exists.

    Vector runs as the host user, so the file stays ``0600``.

    Args:
        paths: Lab layout.
        passwords: From :func:`ensure_env_file`.

    Returns:
        True if the file was created.
    """
    if paths.vector_secret.exists():
        return False
    _private_dir(paths.vector_secret.parent)
    fd = os.open(paths.vector_secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(passwords["AGENTWATCH_WRITER_PASSWORD"])
    return True


def initialise(paths: LabPaths, image: str, run: CommandRunner = run_command) -> list[str]:
    """Run every init step, creating only what is missing.

    Args:
        paths: Lab layout.
        image: OpenSearch image used to run ``hash.sh``.
        run: Command runner (injected for tests).

    Returns:
        Human-readable notes on what was created, empty if nothing was.

    Raises:
        LabInitError: If a step fails or the state is inconsistent.
    """
    notes: list[str] = []
    existed = paths.env_file.exists()
    passwords = ensure_env_file(paths)
    if not existed:
        notes.append(f"wrote {paths.env_file} with new random passwords")
    _private_dir(paths.state_dir)
    if ensure_certificates(paths, run):
        notes.append(f"created the lab CA and node certificate in {paths.certs_dir}")
    if ensure_users_file(paths, passwords, image, run):
        notes.append(f"wrote {paths.users_file}")
    if ensure_vector_secret(paths, passwords):
        notes.append(f"wrote {paths.vector_secret}")
    if not paths.vector_dir.exists():
        _private_dir(paths.vector_dir)
        notes.append(f"created {paths.vector_dir}")
    return notes
