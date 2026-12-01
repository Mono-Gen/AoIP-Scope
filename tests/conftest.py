"""
pytest の共通設定。

テスト用 PCAP（tests/*.pcap）は Git に含めない方針なので、テスト開始時に欠けているものだけを
generate_test_pcaps.py で生成する。これで新しく clone した環境でも、PCAP を使うテストが黙ってスキップされない。
"""
import os
import sys

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)


@pytest.fixture(scope="session", autouse=True)
def ensure_test_pcaps():
    import generate_test_pcaps
    for name, generate in generate_test_pcaps.GENERATORS.items():
        if not os.path.exists(os.path.join(TESTS_DIR, name)):
            generate(TESTS_DIR)
