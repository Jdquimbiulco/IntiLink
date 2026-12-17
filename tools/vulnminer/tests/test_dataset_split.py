import tempfile
import unittest
from pathlib import Path

import pandas as pd
from src.semma.sample import generate_samples
from src.semma.split import split_dataset, write_splits


class DatasetSplitTests(unittest.TestCase):
    def test_generated_dataset_includes_new_language_groups(self):
        dataset = generate_samples()

        self.assertTrue(
            {
                "c",
                "cpp",
                "csharp",
                "go",
                "php",
                "ruby",
                "sql",
                "shell",
                "terraform",
                "yaml",
                "dockerfile",
                "compose",
                "kubernetes",
                "nginx",
                "github_actions",
            }.issubset(set(dataset["language"]))
        )
        self.assertGreater(len(dataset), 529)
        self.assertIn("SECURITY_MISCONFIG", set(dataset["category"]))
        self.assertGreaterEqual(int((dataset["is_vulnerable"] == 0).sum()), 100)

    def test_multilanguage_rows_are_added_only_to_training(self):
        dataset = generate_samples()
        additional = dataset[dataset["source"] == "Controlled_Multilanguage_Lab"]
        base = dataset[dataset["source"] != "Controlled_Multilanguage_Lab"]

        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "data" / "processed"
            quality = write_splits(base, output_dir, additional_train_rows=additional)
            train = pd.read_csv(output_dir / "train.csv")
            validation = pd.read_csv(output_dir / "val.csv")
            test = pd.read_csv(output_dir / "test.csv")

        self.assertEqual(quality["total_records"], len(dataset))
        self.assertTrue((train["source"] == "Controlled_Multilanguage_Lab").any())
        self.assertFalse((validation["source"] == "Controlled_Multilanguage_Lab").any())
        self.assertFalse((test["source"] == "Controlled_Multilanguage_Lab").any())

    def test_groups_and_normalized_hashes_do_not_cross_partitions(self):
        train, validation, test = split_dataset(generate_samples())
        partitions = [train, validation, test]
        for column in ["group_id", "content_hash"]:
            values = [set(partition[column]) for partition in partitions]
            self.assertFalse(values[0] & values[1])
            self.assertFalse(values[0] & values[2])
            self.assertFalse(values[1] & values[2])


if __name__ == "__main__":
    unittest.main()
