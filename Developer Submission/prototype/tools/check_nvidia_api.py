from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.config import load_experiment_config
from spec2scanner.nvidia import GenerationError, dotenv_value, post_json


def main() -> None:
    parser = argparse.ArgumentParser(description="Check the configured NVIDIA model endpoint.")
    parser.add_argument("--timeout", type=int, default=30, help="Request timeout in seconds.")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be at least 1")

    config = load_experiment_config(ROOT / "configs" / "experiment.toml")
    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not api_key:
        api_key = dotenv_value(ROOT / ".env", "NVIDIA_API_KEY")
    if not api_key:
        raise SystemExit("NVIDIA_API_KEY is not set in the shell or prototype/.env")

    try:
        response = post_json(
            f"{config.model.base_url}/chat/completions",
            {
                "model": config.model.name,
                "temperature": 0.0,
                "top_p": 1.0,
                "max_tokens": 16,
                "stream": False,
                "messages": [{"role": "user", "content": "Reply with ready."}],
            },
            api_key,
            args.timeout,
        )
    except GenerationError as error:
        raise SystemExit(f"NVIDIA API check failed: {error}") from None
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise SystemExit("NVIDIA API check returned no message content") from error
    if not isinstance(content, str) or not content.strip():
        raise SystemExit("NVIDIA API check returned empty message content")
    print(f"NVIDIA API check passed for {config.model.name}")


if __name__ == "__main__":
    main()
