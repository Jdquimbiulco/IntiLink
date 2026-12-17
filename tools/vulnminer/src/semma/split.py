"""Partición agrupada para prevenir fuga de variantes entre conjuntos SEMMA."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from src.semma.dataset_validation import validate_partition_isolation

RANDOM_SEED = 42


def _group_split(dataset: pd.DataFrame, test_size: float, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_index, test_index = next(splitter.split(dataset, groups=dataset["group_id"]))
    return dataset.iloc[train_index].copy(), dataset.iloc[test_index].copy()


def split_dataset(dataset: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Genera train/validation/test sin grupos ni hashes compartidos."""
    categories = set(dataset["category"])
    best_split = None
    best_score = float("inf")
    for seed in range(RANDOM_SEED, RANDOM_SEED + 200):
        train, remaining = _group_split(dataset, test_size=0.30, seed=seed)
        validation, test = _group_split(remaining, test_size=0.50, seed=seed + 1)
        partitions = (train, validation, test)
        missing_categories = sum(len(categories - set(partition["category"])) for partition in partitions)
        target_sizes = (0.70, 0.15, 0.15)
        size_error = sum(abs(len(partition) / len(dataset) - target) for partition, target in zip(partitions, target_sizes))
        score = missing_categories * 1000 + size_error
        if score < best_score:
            best_split = partitions
            best_score = score
    return best_split


def write_splits(
    dataset: pd.DataFrame,
    output_dir: Path,
    additional_train_rows: pd.DataFrame | None = None,
) -> dict[str, int]:
    output_dir.mkdir(parents=True, exist_ok=True)
    train, validation, test = split_dataset(dataset)
    if additional_train_rows is not None:
        train = pd.concat([train, additional_train_rows], ignore_index=True)
    partitions = {"train": train, "val": validation, "test": test}
    for name, partition in partitions.items():
        partition.to_csv(output_dir / f"{name}.csv", index=False, encoding="utf-8")

    errors = validate_partition_isolation([output_dir / "train.csv", output_dir / "val.csv", output_dir / "test.csv"])
    if errors:
        raise ValueError("Partición inválida: " + " ".join(errors))

    quality = {
        "random_seed": RANDOM_SEED,
        "total_records": len(dataset) + (len(additional_train_rows) if additional_train_rows is not None else 0),
        "partitions": {name: len(partition) for name, partition in partitions.items()},
        "shared_groups": 0,
        "shared_content_hashes": 0,
    }
    reports_dir = output_dir.parent.parent / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "data_quality.json").write_text(json.dumps(quality, indent=2), encoding="utf-8")
    return quality
