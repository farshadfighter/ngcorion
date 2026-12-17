"""Stage and commit an IOS XR change through its exclusive configuration mode."""

from .collect import rejected


def apply_candidate(cli, block: str) -> str:
    entered_exclusive = False
    try:
        entered = cli.config_mode(config_command="configure exclusive")
        if rejected(entered) or not cli.check_config_mode():
            raise RuntimeError("could not enter exclusive configuration mode")
        entered_exclusive = True
        staged = cli.send_config_set(
            [line for line in block.splitlines() if line.strip()],
            enter_config_mode=False, exit_config_mode=False, read_timeout=180,
            error_pattern=r"(?im)^[ \t]*%",
        )
        if rejected(staged):
            raise RuntimeError("configuration rejected")
        committed = cli.commit()
        if rejected(committed):
            raise RuntimeError("commit rejected")
    except Exception as exc:
        # Never include device echoes in a remediation report. Abort only
        # if this session is actually in configuration mode.
        try:
            if entered_exclusive and cli.check_config_mode():
                cli.send_command_timing("abort")
        except Exception:
            pass
        raise RuntimeError("IOS XR candidate configuration or commit failed") from exc
    cli.exit_config_mode()
    return "IOS XR configuration committed"
