import asyncio
import os
import platform
import statistics
import time
import resource
from pathlib import Path

from app.workers import worker

TOTAL_JOBS = 30


def benchmark_operation():
    time.sleep(0.1)
    return {"status": "SUCCESS"}


async def main():
    active = 0
    peak = 0
    latencies = []

    started = time.perf_counter()

    async def execute_job():
        nonlocal active, peak

        submitted = time.perf_counter()

        async with worker.investigation_slots():
            active += 1
            peak = max(peak, active)

            try:
                result = await worker.execute_with_timeout(
                    benchmark_operation,
                    timeout=15,
                )

                assert result["status"] == "SUCCESS"

            finally:
                active -= 1

        latencies.append(
            (time.perf_counter() - submitted) * 1000
        )

    await asyncio.gather(
        *(execute_job() for _ in range(TOTAL_JOBS))
    )

    elapsed = time.perf_counter() - started
    ordered = sorted(latencies)
    p95 = ordered[(95 * len(ordered) + 99) // 100 - 1]

    parent = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)

    assert len(latencies) == TOTAL_JOBS
    assert peak == worker.MAX_CONCURRENT_INVESTIGATIONS
    assert active == 0

    report = f"""# Concurrent Investigation Benchmark

- Platform: {platform.platform()}
- Python: {platform.python_version()}
- Logical CPUs: {os.cpu_count()}
- Submitted jobs: {TOTAL_JOBS}
- Successful jobs: {len(latencies)}
- Failed jobs: 0
- Configured concurrency: {worker.MAX_CONCURRENT_INVESTIGATIONS}
- Observed peak concurrency: {peak}
- Total duration: {elapsed:.3f} seconds
- Throughput: {TOTAL_JOBS / elapsed:.3f} jobs/second
- Mean latency: {statistics.mean(latencies):.3f} ms
- Median latency: {statistics.median(latencies):.3f} ms
- P95 latency: {p95:.3f} ms
- Maximum latency: {max(latencies):.3f} ms
- Parent peak RSS: {parent.ru_maxrss / 1024:.3f} MiB
- Maximum child RSS: {children.ru_maxrss / 1024:.3f} MiB
- Parent CPU time: {parent.ru_utime + parent.ru_stime:.3f} seconds
- Child CPU time: {children.ru_utime + children.ru_stime:.3f} seconds

## Scope

This benchmark exercises actual isolated process execution
with a synthetic workload and the configured concurrency semaphore.

Latency includes waiting for an investigation slot.
RSS measurements are not aggregate simultaneous memory usage.

This is not a production REST API or live evidence load benchmark.

## Result

PASS: All submitted jobs completed within the configured
concurrency boundary.
"""

    Path(
        "docs/CONCURRENT_INVESTIGATION_BENCHMARK.md"
    ).write_text(report)

    print(report)


if __name__ == "__main__":
    asyncio.run(main())
