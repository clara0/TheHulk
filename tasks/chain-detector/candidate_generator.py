import json
import re
import sys
from pathlib import Path
from html import escape


# Start with simple window properties only.
VALID_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def generate_markup(candidates):
    anchors = []
    seen = set()

    for candidate in candidates:
        if candidate.get("object") != "window":
            continue

        name = candidate.get("property")

        if not isinstance(name, str):
            continue

        if not VALID_NAME.fullmatch(name):
            continue

        if name in seen:
            continue

        seen.add(name)
        safe_name = escape(name, quote=True)
        anchors.append(f'<a id="{safe_name}" name="{safe_name}"></a>')

    return "\n".join(anchors)


def main():
    if len(sys.argv) != 3:
        print("Usage: python candidate_generator.py "
            "<candidates.json> <output.html>")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    with input_path.open("r", encoding="utf-8") as file:
        candidates = json.load(file)

    if not isinstance(candidates, list):
        raise ValueError("Expected a JSON array")

    markup = generate_markup(candidates)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markup, encoding="utf-8")

    print(f"Generated {len(markup.splitlines())} anchors")
    print(f"Saved to: {output_path}")


if __name__ == "__main__":
    main()