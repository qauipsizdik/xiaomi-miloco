"""stdio 日志轮转测试（launchd 迁移后 backend 自管日志）。"""

import os

from miloco.utils.log_rotation import (
    DEFAULT_BACKUPS,
    DEFAULT_MAX_BYTES,
    _roll_backups,
    _should_rotate,
    rotate_now,
)


def test_defaults_match_supervisord():
    """保留量必须与 supervisord 时代一致,否则迁移前后磁盘占用上限不同。"""
    assert DEFAULT_MAX_BYTES == 10 * 1024 * 1024  # stdout_logfile_maxbytes=10MB
    assert DEFAULT_BACKUPS == 20  # stdout_logfile_backups=20


def test_should_rotate_threshold(tmp_path):
    log = tmp_path / "a.log"
    log.write_bytes(b"x" * 100)
    assert _should_rotate(str(log), 200) is False
    assert _should_rotate(str(log), 100) is True  # >= 阈值即轮转


def test_should_rotate_missing_file_is_false(tmp_path):
    assert _should_rotate(str(tmp_path / "nope.log"), 1) is False


def test_roll_backups_shifts_and_drops_oldest(tmp_path):
    log = tmp_path / "a.log"
    for idx in range(1, 4):
        (tmp_path / f"a.log.{idx}").write_text(f"gen{idx}")

    _roll_backups(str(log), backups=3)

    # .1→.2、.2→.3;原 .3 超出保留份数被覆盖丢弃
    assert (tmp_path / "a.log.2").read_text() == "gen1"
    assert (tmp_path / "a.log.3").read_text() == "gen2"
    assert not (tmp_path / "a.log.4").exists()


def test_rotate_now_redirects_fd_to_new_file(tmp_path):
    """轮转后写入必须落到新文件,旧内容保留在 .1 —— 这是本模块的核心保证。"""
    log = tmp_path / "b.log"
    log.write_text("old-content\n")

    saved_out, saved_err = os.dup(1), os.dup(2)
    fd = os.open(str(log), os.O_WRONLY | os.O_APPEND)
    try:
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        os.close(fd)

        assert rotate_now(str(log), backups=3) is True
        os.write(1, b"after-rotate\n")
    finally:
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(saved_out)
        os.close(saved_err)

    assert (tmp_path / "b.log.1").read_text() == "old-content\n"
    assert log.read_text() == "after-rotate\n"


def test_rotate_now_missing_file_returns_false(tmp_path):
    """目标不存在时安全失败,不抛异常(轮转线程不能因此退出)。"""
    assert rotate_now(str(tmp_path / "gone.log"), backups=3) is False


def test_rotated_file_not_world_readable(tmp_path):
    """轮转出的新文件必须 0o600(CodeQL #619):日志含 did / 家庭房间名等。"""
    log = tmp_path / "c.log"
    log.write_text("x\n")

    saved_out, saved_err = os.dup(1), os.dup(2)
    fd = os.open(str(log), os.O_WRONLY | os.O_APPEND)
    try:
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        os.close(fd)
        assert rotate_now(str(log), backups=2) is True
    finally:
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(saved_out)
        os.close(saved_err)

    mode = log.stat().st_mode & 0o777
    assert mode == 0o600, f"轮转新文件权限应为 0o600, 实际 {oct(mode)}"
