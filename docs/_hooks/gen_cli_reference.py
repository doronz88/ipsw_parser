"""MkDocs hook that generates the CLI reference (``cli.md``) from the Typer command tree.

The page is made from the objects which power ``--help``, so it cannot drift from the code.
The click commands are read through their public attributes only.
"""

import logging
from typing import Any

from mkdocs.structure.files import File

URI = "cli.md"


def _cell(text: str) -> str:
    """Make a help string fit a one-line Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|")


def _table(title: str, records: list[tuple[str, str]]) -> list[str]:
    if not records:
        return []
    rows = [f"| `{_cell(name)}` | {_cell(text)} |" for name, text in records]
    return [f"| {title} | Description |", "| --- | --- |", *rows, ""]


def _walk(command: Any, context: Any, out: list[str]) -> None:
    depth = context.command_path.count(" ")
    if depth:
        out += [f"{'#' * (depth + 1)} `{context.command_path}`", ""]
    # \b is click's mark for a paragraph which is not rewrapped: its lines are kept in a block
    text, _, verbatim = (command.help or "").partition("\b")
    out += [text.strip(), ""]
    if verbatim.strip():
        out += ["```text", verbatim.strip("\n"), "```", ""]
    commands = getattr(command, "commands", None)
    if commands is not None:
        for sub in commands.values():
            _walk(sub, sub.context_class(sub, info_name=sub.name, parent=context), out)
        return
    out += ["```text", f"{context.command_path} {' '.join(command.collect_usage_pieces(context))}".rstrip(), "```", ""]
    records = [(param, param.get_help_record(context)) for param in command.params]
    for title, kind in (("Argument", True), ("Option", False)):
        out += _table(title, [r for p, r in records if r is not None and (p.param_type_name == "argument") == kind])


def on_files(files: Any, config: Any) -> Any:
    import typer

    # Importing the CLI installs its debug logging, which the build of the site is not to be drowned in
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    from ipsw_parser.__main__ import cli

    root.handlers[:] = handlers
    root.setLevel(level)

    command = typer.main.get_command(cli)
    out = [
        "# CLI Reference",
        "",
        "Every `ipsw-parser` command, generated from the CLI itself when the site is built. "
        "The [guides](guides/extract.md) show them at work.",
        "",
    ]
    _walk(command, command.context_class(command, info_name="ipsw-parser"), out)
    files.append(File.generated(config, URI, content="\n".join(out)))
    return files
