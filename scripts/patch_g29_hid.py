#!/usr/bin/env python3
import pathlib
import re
import sys

WHEEL_REPORT_DESC = [
    0x05, 0x01,
    0x09, 0x04,
    0xA1, 0x01,
    0x85, 0x01,
    0x09, 0x30,
    0x15, 0x00,
    0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10,
    0x95, 0x01,
    0x81, 0x02,
    0x09, 0x31,
    0x09, 0x32,
    0x09, 0x33,
    0x09, 0x34,
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x95, 0x04,
    0x81, 0x02,
    0x09, 0x39,
    0x15, 0x00,
    0x25, 0x07,
    0x35, 0x00,
    0x46, 0x3B, 0x01,
    0x65, 0x14,
    0x75, 0x04,
    0x95, 0x01,
    0x81, 0x42,
    0x65, 0x00,
    0x75, 0x04,
    0x95, 0x01,
    0x81, 0x03,
    0x05, 0x09,
    0x19, 0x01,
    0x29, 0x18,
    0x15, 0x00,
    0x25, 0x01,
    0x75, 0x01,
    0x95, 0x18,
    0x81, 0x02,
    0xC0,
]

DESC_LEN = len(WHEEL_REPORT_DESC)


def format_c_array(data, per_line=8):
    lines = []
    for i in range(0, len(data), per_line):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + per_line])
        lines.append(f"\t\t{chunk},")
    return "\n".join(lines)


def find_keyboard_hid_file(kernel_dir):
    gadget_dir = kernel_dir / "drivers" / "usb" / "gadget"
    if not gadget_dir.exists():
        return None
    candidates = sorted(gadget_dir.rglob("*.c")) + sorted(gadget_dir.rglob("*.h"))
    for path in candidates:
        if "keyboard" in path.name.lower() and "hid" in path.name.lower():
            return path
    for path in candidates:
        text = path.read_text(errors="ignore")
        if "ghid_device_android_keyboard" in text and "report_desc" in text:
            return path
    return None


def main():
    if len(sys.argv) != 2:
        print("Usage: patch_g29_hid.py <kernel_source_dir>", file=sys.stderr)
        return 2

    kernel_dir = pathlib.Path(sys.argv[1]).resolve()
    target = find_keyboard_hid_file(kernel_dir)
    if target is None:
        print("ERROR: Could not locate NetHunter HID keyboard descriptor file!", file=sys.stderr)
        return 1

    print(f"Found HID keyboard descriptor file: {target}")
    src = target.read_text(encoding="utf-8", errors="ignore")

    struct_pattern = re.compile(
        r"(static\s+struct\s+hidg_func_descriptor\s+ghid_device_android_keyboard\s*=\s*\{)(.*?)(\};)",
        re.DOTALL,
    )
    match = struct_pattern.search(src)
    if not match:
        print("ERROR: Could not match ghid_device_android_keyboard struct!", file=sys.stderr)
        print("\n".join(src.splitlines()[:120]))
        return 1

    new_body = (
        "\n\t.subclass\t\t= 0,\n"
        "\t.protocol\t\t= 0,\n"
        "\t.report_length\t\t= 11,\n"
        f"\t.report_desc_length\t= {DESC_LEN},\n"
        "\t.report_desc\t\t= {\n"
        f"{format_c_array(WHEEL_REPORT_DESC)}\n"
        "\t}\n"
    )
    patched = src[: match.start()] + match.group(1) + new_body + match.group(3) + src[match.end() :]
    target.write_text(patched, encoding="utf-8")
    print(f"Patched {target} successfully (report_length=11, report_desc_length={DESC_LEN}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
