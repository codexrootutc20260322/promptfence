#!/usr/bin/env python3

from promptfence_v2 import Finding, load_text, main, sanitize_text, scan_text

__all__ = ["Finding", "load_text", "main", "sanitize_text", "scan_text"]


if __name__ == "__main__":
    raise SystemExit(main())
