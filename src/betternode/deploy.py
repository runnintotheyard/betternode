"""Self-contained release bundle builder and Core-ready SSH push-deployer (zero PAT on nodes)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
import tarfile
from typing import Any

from betternode import __version__
from betternode.config import NodeConfig, dump_toml
from betternode.models import StateError
from betternode.shell import CommandRunner
from betternode.progress import Progress, phase


def build_release_bundle(repo_root: Path, output_path: Path) -> dict[str, Any]:
    """Package betternode 1.6.18 into a self-contained tar.gz with SHA256SUMS (no GitHub PAT needed)."""
    src_pkg = repo_root / "src" / "betternode"
    bootstrap_sh = repo_root / "bootstrap" / "bootstrap.sh"
    install_sh = repo_root / "bootstrap" / "install.sh"
    pyproject = repo_root / "pyproject.toml"
    example = repo_root / "node.toml.example"

    if not src_pkg.is_dir() or not bootstrap_sh.is_file():
        raise StateError(
            f"Missing BetterNode 1.6.18 sources under {repo_root}",
            hint="Run build-bundle from the repository root containing src/betternode and bootstrap/.",
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"betternode-{__version__}"
    checksums: list[str] = []

    def _add_file(tf: tarfile.TarFile, real_path: Path, arc_rel: str, executable: bool = False) -> None:
        data = real_path.read_bytes()
        # Normalize CRLF -> LF for shell scripts built on Windows
        if arc_rel.endswith(".sh"):
            data = data.replace(b"\r\n", b"\n")
        digest = hashlib.sha256(data).hexdigest()
        checksums.append(f"{digest}  {arc_rel}")
        info = tarfile.TarInfo(name=f"{prefix}/{arc_rel}")
        info.size = len(data)
        info.mode = 0o755 if executable else 0o644
        tf.addfile(info, io.BytesIO(data))

    with tarfile.open(output_path, "w:gz") as tf:
        for file_path in sorted(src_pkg.rglob("*")):
            if file_path.is_file() and "__pycache__" not in file_path.parts and file_path.suffix != ".pyc":
                rel = file_path.relative_to(repo_root).as_posix()
                _add_file(tf, file_path, rel, executable=False)
        _add_file(tf, bootstrap_sh, "bootstrap/bootstrap.sh", executable=True)
        if install_sh.is_file():
            _add_file(tf, install_sh, "install.sh", executable=True)
        if pyproject.is_file():
            _add_file(tf, pyproject, "pyproject.toml", executable=False)
        if example.is_file():
            _add_file(tf, example, "node.toml.example", executable=False)

        sums_bytes = ("\n".join(sorted(checksums)) + "\n").encode("utf-8")
        info = tarfile.TarInfo(name=f"{prefix}/SHA256SUMS")
        info.size = len(sums_bytes)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(sums_bytes))

    bundle_sha = hashlib.sha256(output_path.read_bytes()).hexdigest()
    return {
        "bundle_path": str(output_path),
        "version": __version__,
        "files_count": len(checksums),
        "sha256": bundle_sha,
    }


@dataclass(slots=True)
class CoreDeploySpec:
    """Parameters passed by BetterNode Monitoring Core (or operator CLI) to provision a fresh VPS."""

    host: str
    ssh_user: str
    initial_ssh_port: int
    ssh_identity_file: str | None
    node_config: NodeConfig
    remnanode_secret_key: str
    mtls_ca_cert_pem: str | None = None
    mtls_node_cert_pem: str | None = None
    mtls_node_key_pem: str | None = None


def deploy_node_over_ssh(
    spec: CoreDeploySpec,
    bundle_path: Path,
    runner: CommandRunner,
    *, progress: Progress | None = None,
) -> dict[str, Any]:
    """
    Push-deploy BetterNode 1.6.18 to a fresh VPS over SSH without storing any master tokens on the node.
    - Uploads self-contained bundle (no GitHub PAT on node).
    - Writes /etc/betternode/node.toml, /opt/remnanode/.env (node-scoped SECRET_KEY only),
      and optional per-node mTLS cert/key.
    - Runs bootstrap.sh and `betternode apply --json`.
    """
    if not bundle_path.is_file():
        raise StateError(f"Release bundle not found: {bundle_path}")

    stream = getattr(runner, "run_progress", None)
    if progress and not callable(stream):
        raise StateError("Deployment runner does not support progress")

    target = f"{spec.ssh_user}@{spec.host}"
    ssh_base = [
        "ssh",
        "-p",
        str(spec.initial_ssh_port),
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "BatchMode=yes",
    ]
    scp_base = [
        "scp",
        "-P",
        str(spec.initial_ssh_port),
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "BatchMode=yes",
    ]
    if spec.ssh_identity_file:
        ssh_base.extend(["-i", spec.ssh_identity_file])
        scp_base.extend(["-i", spec.ssh_identity_file])

    remote_bundle = f"/tmp/betternode-{__version__}-bundle.tar.gz"
    with phase(progress, "upload"):
        runner.run([*scp_base, str(bundle_path), f"{target}:{remote_bundle}"], check=True, timeout=120)

    with phase(progress, "bootstrap"):
        # Extract and run bootstrap.sh
        runner.run(
            [
                *ssh_base,
                target,
                f"rm -rf /tmp/betternode-{__version__} && tar -xzf {remote_bundle} -C /tmp && "
                f"/tmp/betternode-{__version__}/bootstrap/bootstrap.sh /tmp/betternode-{__version__} && "
                f"rm -f {remote_bundle}",
            ],
            check=True,
            timeout=240,
        )

    with phase(progress, "config"):
        # Write node.toml and node-only SECRET_KEY over stdin (never in CLI argv or shell history)
        runner.run(
            [*ssh_base, target, "install -d -m 0700 /etc/betternode && cat > /etc/betternode/node.toml && chmod 0600 /etc/betternode/node.toml"],
            input_text=dump_toml(spec.node_config),
            check=True,
            timeout=30,
        )
    with phase(progress, "credentials"):
        runner.run(
            [*ssh_base, target, "install -d -m 0700 /opt/remnanode && cat > /opt/remnanode/.env && chmod 0600 /opt/remnanode/.env"],
            input_text=f"SECRET_KEY={spec.remnanode_secret_key}\n",
            check=True,
            timeout=30,
        )

    # Upload individual node mTLS certs if provided by Core CA
    if spec.mtls_ca_cert_pem and spec.mtls_node_cert_pem and spec.mtls_node_key_pem:
        with phase(progress, "mtls"):
            runner.run([*ssh_base, target, "install -d -m 0700 /etc/betternode/mtls"], check=True, timeout=15)
            for fname, pem, mode in (
                ("ca.crt", spec.mtls_ca_cert_pem, "0644"),
                ("node.crt", spec.mtls_node_cert_pem, "0644"),
                ("node.key", spec.mtls_node_key_pem, "0600"),
            ):
                runner.run(
                    [*ssh_base, target, f"cat > /etc/betternode/mtls/{fname} && chmod {mode} /etc/betternode/mtls/{fname}"],
                    input_text=pem,
                    check=True,
                    timeout=30,
                )

    if progress and stream:
        output = stream([*ssh_base, target, "betternode apply --json --progress"], progress, timeout=600)
    else:
        output = runner.run([*ssh_base, target, "betternode apply --json"], check=True, timeout=600).stdout
    return {
        "node_id": spec.node_config.node.id,
        "host": spec.host,
        "target_ssh_port": spec.node_config.ssh.port,
        "apply_output": output.strip(),
    }
