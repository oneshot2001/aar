"""List the rows each KAT slice reads and resolve their inputs.

The kats/relying-party row protocol (D-83 part 11) uses one *.inputs.json sidecar per row.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .cbor import dumps, loads

ROOT = Path(__file__).resolve().parent.parent
KAT_DIRECTORIES = (
    ROOT / "kats" / "positive",
    ROOT / "kats" / "class-boundary",
    ROOT / "kats" / "terminal-state",
    ROOT / "kats" / "evidence-commit",
    ROOT / "kats" / "countersign",
)
RELYING_PARTY_DIRECTORY = ROOT / "kats" / "relying-party"


def _required_fixtures(directory: Path, pattern: str) -> list[Path]:
    paths = list(directory.glob(pattern))
    if not paths:
        raise ValueError(f"{directory.relative_to(ROOT)}: no {pattern} fixtures")
    return paths


def _fixture_paths() -> list[Path]:
    return sorted(path for directory in KAT_DIRECTORIES for path in _required_fixtures(directory, "*.cbor"))


def _stateful_fixture_paths() -> list[Path]:
    kats = ROOT / "kats"
    stateful = {kats / "positive" / "stateful", kats / "negative" / "stateful"}
    stateful.update(directory for directory in kats.glob("*/stateful") if directory.is_dir())
    return sorted(path for directory in sorted(stateful) for path in _required_fixtures(directory, "*.bundle.cbor"))


def _c2_fixture_paths() -> list[Path]:
    paths = _fixture_paths()
    paths.extend(_required_fixtures(ROOT / "kats" / "negative", "*.cbor"))
    paths.extend(_stateful_fixture_paths())
    paths.extend(_rp_fixture_paths())
    return sorted(paths)


def _rp_fixture_paths() -> list[Path]:
    """One row per inputs sidecar; the row path is the virtual <name>.cbor beside it."""
    return [
        path.with_name(path.name.removesuffix(".inputs.json") + ".cbor")
        for path in _required_fixtures(RELYING_PARTY_DIRECTORY, "*.inputs.json")
    ]


def _inputs_path(path: Path) -> Path | None:
    candidate = path.with_name(path.name.removesuffix(".cbor") + ".inputs.json")
    return candidate if candidate.exists() else None


def _bundle_path(path: Path) -> Path:
    """The bundle bytes a row evaluates: the sidecar's `bundle` (relative to it) or <name>.cbor."""
    inputs_path = _inputs_path(path)
    bundle = json.loads(inputs_path.read_text(encoding="utf-8")).get("bundle") if inputs_path else None
    return path.parent / bundle if bundle else path


def _rp_inputs(path: Path) -> dict[str, Any] | None:
    """The evaluate() keyword arguments named by a row's inputs sidecar; null = not supplied."""
    inputs_path = _inputs_path(path)
    if inputs_path is None:
        return None
    from .cli import _trust_policy
    from .relying_party import load_configuration
    inputs = json.loads(inputs_path.read_text(encoding="utf-8"))
    sibling = lambda name: None if name is None else path.with_name(name)  # noqa: E731
    state = lambda name: None if name is None else json.loads(sibling(name).read_text(encoding="utf-8"))  # noqa: E731
    replay = state(inputs["replay_state"])
    return {
        "evaluated_at": inputs["at"],
        "configuration": load_configuration(sibling(inputs["policy"]), sibling(inputs["signing_key"]), inputs["at"]),
        "configured_trust_policy": None if inputs["trust_policy"] is None else _trust_policy(sibling(inputs["trust_policy"])),
        "prior_state": state(inputs["prior_state"]), "replay_state": None if replay is None else replay_bytes(replay),
    }


def replay_bytes(value: dict[str, Any]) -> dict[str, Any]:
    """A replay-state JSON mirror with its hex fields decoded, as the CLI and the harness read it."""
    return {"entries": [{key: bytes.fromhex(item) for key, item in entry.items()} for entry in value.get("entries", [])]}


def _sidecar_path(path: Path) -> Path:
    if path.name.endswith(".bundle.cbor"):
        return path.with_name(path.name.removesuffix(".bundle.cbor") + ".json")
    return path.with_suffix(".json")


def _prior_path(path: Path) -> Path | None:
    if not path.name.endswith(".bundle.cbor"):
        return None
    candidate = path.with_name(path.name.removesuffix(".bundle.cbor") + ".prior.json")
    return candidate if candidate.exists() else None


OBJECT_ARTIFACT_CATEGORY = {
    "anchor-record-envelope": "anchors",
    "credential-envelope": "credentials",
    "delegation-envelope": "delegations",
    "epoch-event-envelope": "epoch_events",
    "epoch-manifest-envelope": "epoch_manifests",
    "merkle-batch-envelope": "merkle_batches",
    "merkle-membership-proof": "merkle_proofs",
    "receipt-envelope": "receipts",
    "request-envelope": "requests",
    "rotation-continuity-envelope": "rotations",
    "status-snapshot-envelope": "status_snapshots",
}


def _context_for_standalone(raw: bytes, sidecar: dict[str, Any], base_raw: bytes) -> bytes | None:
    object_type = sidecar.get("object_type")
    category = OBJECT_ARTIFACT_CATEGORY.get(object_type)
    if category is None:
        return None
    base = loads(base_raw)
    target = loads(raw)
    artifacts = base["artifacts"]
    if any(dumps(item) == raw for item in artifacts[category]):
        return base_raw
    artifacts[category].append(target)
    if category == "merkle_proofs":
        artifacts[category].sort(key=lambda item: (item["batch_id"], item["leaf_index"]))
    else:
        field = {
            "anchors": "anchor_id", "credentials": "credential_id",
            "delegations": "delegation_id", "epoch_events": "event_id",
            "epoch_manifests": "manifest_id", "merkle_batches": "batch_id",
            "receipts": "receipt_id", "requests": "request_id",
            "rotations": "rotation_id", "status_snapshots": "snapshot_id",
        }[category]
        artifacts[category].sort(key=lambda item: loads(item[0])[field])
    return dumps(base)
