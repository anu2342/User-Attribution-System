
import inspect

from app.services import investigation, attribution

functions_to_inspect = [
    investigation.investigate_event,
    attribution.determine_attribution,
    attribution.build_identity,
]

for function in functions_to_inspect:
    print("\n" + "=" * 70)
    print("FUNCTION:", function.__name__)
    print("=" * 70)

    print("\nFUNCTION SIGNATURE:")
    print(inspect.signature(function))

    print("\nFUNCTION SOURCE CODE:")
    try:
        print(inspect.getsource(function))
    except (OSError, TypeError) as error:
        print("Could not read source:", error)
