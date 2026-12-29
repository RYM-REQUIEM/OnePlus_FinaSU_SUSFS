"""Select FinaSU's unsupported Path Hide implementation without modifying SUSFS."""

from pathlib import Path


SOURCE = Path("KernelSU/kernel/feature/path_hide.c")
GUARDS = (
    "#if defined(__aarch64__) && !defined(CONFIG_KSU_SUSFS_SUS_PATH)\n",
    "#if defined(__aarch64__)\n",
)
DISABLED = "#if 0 /* Standalone FinaSU Path Hide disabled */\n"


def main() -> None:
    if not SOURCE.is_file():  # Older releases have no standalone Path Hide.
        return

    text = SOURCE.read_text(encoding="utf-8")
    if DISABLED in text:
        return

    matched_guard = next((g for g in GUARDS if g in text), None)
    # Keep the upstream status API and lifecycle stubs required by the driver.
    fallback = text.partition(matched_guard)[2].rpartition("\n#else\n")[2] if matched_guard else ""
    required = ("cmd->supported = 0;", "return -EOPNOTSUPP;", "ksu_path_hide_init(", "ksu_path_hide_exit(")
    if not matched_guard or text.count(matched_guard) != 1 or not all(marker in fallback for marker in required):
        raise SystemExit("::error::Unexpected FinaSU path_hide.c fallback layout")

    SOURCE.write_text(text.replace(matched_guard, DISABLED, 1), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
