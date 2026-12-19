
import subprocess


class LinuxAuditCollector:
    """Collect Linux audit records using ausearch."""

    def collect(self, max_events: int = 100):
        if not 1 <= max_events <= 1000:
            raise ValueError("max_events must be between 1 and 1000")

        try:
            result = subprocess.run(
                [
                    "ausearch",
                    "--raw",
                    "-m",
                    "SYSCALL,PATH",
                    "--start",
                    "today",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

        except FileNotFoundError as exc:
            raise RuntimeError(
                "ausearch is not installed or not available in PATH"
            ) from exc

        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "Linux audit collection timed out"
            ) from exc

        if result.returncode not in (0, 1):
            raise RuntimeError(
                f"ausearch failed: {result.stderr.strip()}"
            )

        lines = [
            line.strip()
            for line in result.stdout.splitlines()
            if "type=" in line
        ]

        return lines[-max_events:]
