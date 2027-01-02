import asyncio
import multiprocessing
import pickle
import time

MAX_RESULT_BYTES = 8 * 1024 * 1024


def _execute(connection, function, args):
    try:
        result = function(*args)

        payload = pickle.dumps(
            ("SUCCESS", result),
            protocol=pickle.HIGHEST_PROTOCOL,
        )

        if len(payload) > MAX_RESULT_BYTES:
            raise ValueError("Investigation result exceeds size limit")

        connection.send_bytes(payload)

    except BaseException:
        try:
            connection.send_bytes(
                pickle.dumps(("FAILED", None))
            )
        except (OSError, EOFError):
            pass

    finally:
        connection.close()


def _receive(connection):
    payload = connection.recv_bytes(
        maxlength=MAX_RESULT_BYTES
    )
    return pickle.loads(payload)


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
    receive_task = None

    try:
        process.start()
        sender.close()

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            raise asyncio.TimeoutError(
                "Isolated investigation timed out"
            )

        receive_task = asyncio.create_task(
            asyncio.to_thread(_receive, receiver)
        )

        try:
            status, result = await asyncio.wait_for(
                asyncio.shield(receive_task),
                timeout=remaining,
            )

        except asyncio.TimeoutError:
            raise

        except (EOFError, OSError) as exc:
            raise RuntimeError(
                "Investigation process closed unexpectedly"
            ) from exc

        if status != "SUCCESS":
            raise RuntimeError(
                "Isolated investigation failed"
            )

        return result

    finally:
        sender.close()

        if process.pid is not None:
            if process.is_alive():
                process.terminate()

            await asyncio.to_thread(process.join, 0.5)

            if process.is_alive():
                process.kill()
                await asyncio.to_thread(process.join, 0.5)

            if not process.is_alive():
                process.close()

        if receive_task is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(receive_task),
                    timeout=1,
                )
            except (Exception, asyncio.CancelledError):
                receive_task.cancel()

        receiver.close()
