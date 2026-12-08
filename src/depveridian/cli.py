"""Command-line interface entrypoint for Depveridian."""

from __future__ import annotations

import typer

from depveridian import APP_NAME, __version__

app = typer.Typer(
    name="depveridian",
    help="Trust your dependencies. Verify before you install.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{APP_NAME} {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the Depveridian version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """Depveridian software supply chain verification CLI."""


if __name__ == "__main__":
    app()
