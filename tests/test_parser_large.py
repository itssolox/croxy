from __future__ import annotations

import time
import unittest

from parser import parse_proxies


class LargeParserTests(unittest.TestCase):
    def test_20k_lines_parse_quickly_and_deduplicate(self):
        lines = [
            f"10.{(index // 250) % 250}.{index % 250}.1:{1000 + index % 60000}"
            for index in range(20000)
        ]
        text = "\n".join(lines)

        started = time.perf_counter()
        proxies = parse_proxies(text)
        elapsed = time.perf_counter() - started

        self.assertEqual(len(proxies), 20000)
        self.assertLess(elapsed, 8.0)

        deduplicated = parse_proxies(text + "\n" + text)
        self.assertEqual(len(deduplicated), 20000)

    def test_mixed_formats_still_parse_in_bulk(self):
        chunks = []
        for index in range(5000):
            base = f"10.{index % 250}.{(index // 250) % 250}.1"
            port = 1000 + index
            chunks.append(f"{base}:{port}")
            chunks.append(f"socks5://user{index}:pass{index}@{base}:{port + 1}")
            chunks.append(f"{base}:{port + 2}:user{index}:pass{index}")
            chunks.append(f"user{index}:pass{index}@{base}:{port + 3}")

        proxies = parse_proxies("\n".join(chunks))
        self.assertEqual(len(proxies), 20000)


if __name__ == "__main__":
    unittest.main()
