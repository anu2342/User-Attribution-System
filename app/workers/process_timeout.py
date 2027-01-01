import asyncio
import multiprocessing
import time


def _execute(connection, function, args):
    try:
        result = function(*args)
        connection.send(("SUCCESS", result))
    except BaseException:
        connection.send(("FAILED", None))
    finally:
        connection.close()


async def execute_with_timeout(function, args=(), timeout=300):
    if timeout <= 0:
        raise ValueError("Timeout must be positive")

    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)

    process = context.Process(
        target=_execute,
        args=(sender, function, args),
    )

    deadline = time.monotonic() + timeout

    try:
        process.start()
        sender.close()

        while True:
            if time.monotonic() >= deadline:
                raise asyncio.TimeoutError(
                    "Isolated investigation timed out"
                )

            if receiver.poll():
                try:
                    status, result = receiver.recv()
                except EOFError as exc:
                    raise RuntimeError(
                        "Investigation process closed unexpectedly"
                    ) from exc

                if status != "SUCCESS":
                    raise RuntimeError(
                        "Isolated investigation failed"
                    )

                return result

            if not process.is_alive():
                raise RuntimeError(
                    "Investigation process exited unexpectedly"
                )

            await asyncio.sleep(0.01)

    finally:
        receiver.close()
        sender.close()

        if process.pid is not None:
            if process.is_alive():
                process.terminate()

            process.join(timeout=0.5)

            if process.is_alive():
                process.kill()
                process.join(timeout=0.5)

            if not process.is_alive():
                process.close()
