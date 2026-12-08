"""Validaciones de calidad y aislamiento del dataset SEMMA."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = {
    "id", "language", "source", "project_id", "group_id", "content_hash",
    "code_snippet", "is_vulnerable", "category", "cwe", "owasp_top10",
    "owasp_api", "severity",
}


def normalized_snippet(value: str) -> str:
    """Normaliza variaciones sintéticas para mantenerlas en el mismo grupo."""
    normalized = value.lower()
    normalized = re.sub(r"\b\w+_v\d+\b", "identifier", normalized)
    normalized = re.sub(r"\b\d+\b", "number", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def content_hash(value: str) -> str:
    return hashlib.sha256(normalized_snippet(value).encode("utf-8")).hexdigest()


def validate_dataset(dataset: pd.DataFrame) -> list[str]:
    errors = []
    missing = REQUIRED_COLUMNS - set(dataset.columns)
    if missing:
        errors.append(f"Faltan columnas requeridas: {', '.join(sorted(missing))}")
        return errors
    if len(dataset) < 500:
        errors.append("El dataset debe tener al menos 500 registros.")
    if int((dataset["is_vulnerable"] == 0).sum()) < 100:
        errors.append("El dataset debe tener al menos 100 muestras seguras.")
    if dataset["id"].duplicated().any():
        errors.append("Existen identificadores duplicados.")
    if dataset[["group_id", "content_hash"]].isna().any().any():
        errors.append("Existen grupos o hashes faltantes.")
    return errors


def validate_partition_isolation(partition_paths: list[Path]) -> list[str]:
    seen_groups: dict[str, str] = {}
    seen_hashes: dict[str, str] = {}
    errors = []
    for path in partition_paths:
        partition = path.stem
        dataset = pd.read_csv(path)
        for group in dataset["group_id"].astype(str):
            previous = seen_groups.setdefault(group, partition)
            if previous != partition:
                errors.append(f"El grupo {group} aparece en {previous} y {partition}.")
        for digest in dataset["content_hash"].astype(str):
            previous = seen_hashes.setdefault(digest, partition)
            if previous != partition:
                errors.append(f"El hash {digest} aparece en {previous} y {partition}.")
    return errors
