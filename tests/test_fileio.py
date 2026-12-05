"""Bounded file reading and safe YAML parsing."""

from pathlib import Path

import pytest

from agentwatch.fileio import FileInputError, load_yaml_mapping, read_text_bounded


def test_reads_small_file(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_text("hello", encoding="utf-8")
    assert read_text_bounded(path) == "hello"


def test_missing_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(FileInputError, match="file not found"):
        read_text_bounded(tmp_path / "missing.yaml")


def test_oversized_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "big.txt"
    path.write_text("x" * 11, encoding="utf-8")
    with pytest.raises(FileInputError, match="exceeds the 10-byte limit"):
        read_text_bounded(path, max_bytes=10)


def test_file_at_exact_limit_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "edge.txt"
    path.write_text("x" * 10, encoding="utf-8")
    assert read_text_bounded(path, max_bytes=10) == "x" * 10


def test_invalid_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(FileInputError, match="not valid UTF-8"):
        read_text_bounded(path)


def test_invalid_yaml_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("key: [unclosed", encoding="utf-8")
    with pytest.raises(FileInputError, match="invalid YAML"):
        load_yaml_mapping(path)


def test_non_mapping_yaml_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "list.yaml"
    path.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(FileInputError, match="top level must be a mapping, got list"):
        load_yaml_mapping(path)


def test_unsafe_yaml_tags_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "evil.yaml"
    path.write_text("x: !!python/object/apply:os.system ['true']\n", encoding="utf-8")
    with pytest.raises(FileInputError, match="invalid YAML"):
        load_yaml_mapping(path)
